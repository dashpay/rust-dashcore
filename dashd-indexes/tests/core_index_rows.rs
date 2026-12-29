// SPDX-License-Identifier: MIT

//! Integration tests verifying `dashd-indexes` row codecs against LevelDB rows written directly by
//! release Dash Core v24.0.7 for `addressindex`, `spentindex`, and `timestampindex`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use dash_core_vectors::hex::parse_hex;
use dashd_indexes::addressindex::{
    AddressHash, AddressIndexIteratorHeightKey, AddressIndexIteratorKey, AddressIndexKey,
    AddressType, AddressUnspentKey, AddressUnspentValue, address_bytes_from_script,
};
use dashd_indexes::addressindex_db::{decode_history_value, encode_history_value};
use dashd_indexes::timestampindex::codec::{
    TimestampKey, VALUE as TIMESTAMP_VALUE, iterator_key as timestamp_iterator_key,
};
use dashd_indexes::{BlockHash, SpentIndexKey, SpentIndexValue, Txid};
use serde_json::Value;

const FIXTURE_ENV: &str = "DASHD_INDEX_ROWS_FIXTURE";

fn fixture_path() -> PathBuf {
    if let Ok(path) = std::env::var(FIXTURE_ENV) {
        return PathBuf::from(path);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dashd-v24-index-rows/rows.json")
}

fn load_fixture() -> Value {
    let path = fixture_path();
    let bytes = fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let fixture: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|err| panic!("parse {}: {err}", path.display()));
    assert_eq!(as_str(&fixture["producer"], "version"), "Dash Core version v24.0.7");
    assert_eq!(as_str(&fixture["producer"], "subversion"), "/Dash Core:24.0.7/");
    fixture
}

fn as_str<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or_else(|| panic!("missing string field `{field}` in {value}"))
}

fn as_i64(value: &Value, field: &str) -> i64 {
    value[field].as_i64().unwrap_or_else(|| panic!("missing i64 field `{field}` in {value}"))
}

fn as_u32(value: &Value, field: &str) -> u32 {
    let n =
        value[field].as_u64().unwrap_or_else(|| panic!("missing u64 field `{field}` in {value}"));
    u32::try_from(n).unwrap_or_else(|_| panic!("field `{field}`={n} out of u32 range"))
}

fn as_i32(value: &Value, field: &str) -> i32 {
    let n = as_i64(value, field);
    i32::try_from(n).unwrap_or_else(|_| panic!("field `{field}`={n} out of i32 range"))
}

fn parse_txid(hex: &str) -> Txid {
    hex.parse().unwrap_or_else(|err| panic!("parse txid {hex}: {err}"))
}

fn parse_block_hash(hex: &str) -> BlockHash {
    hex.parse().unwrap_or_else(|err| panic!("parse block hash {hex}: {err}"))
}

fn duffs_from_dash(value: &Value) -> i64 {
    let text = value.to_string();
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((&text, "0"));
    let exponent: i32 = exponent.parse().unwrap();
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: i64 = format!("{whole}{fraction}").parse().unwrap();
    let scale = 8 + exponent - fraction.len() as i32;
    if scale >= 0 {
        digits * 10i64.pow(scale as u32)
    } else {
        let divisor = 10i64.pow((-scale) as u32);
        assert_eq!(digits % divisor, 0, "whole duffs: {text}");
        digits / divisor
    }
}

fn decode_row_bytes(row: &Value) -> (Vec<u8>, Vec<u8>) {
    let key = parse_hex(as_str(row, "key"));
    let value = parse_hex(as_str(row, "value"));
    assert!(!key.is_empty(), "empty key in fixture row");
    (key, value)
}

fn assert_strictly_sorted_keys(rows: &[Value], db_name: &str) {
    let keys: Vec<Vec<u8>> = rows.iter().map(|r| parse_hex(as_str(r, "key"))).collect();
    for pair in keys.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{db_name}: rows not in strict LevelDB key order: {:?} >= {:?}",
            pair[0],
            pair[1]
        );
    }
}

/// Resolves each tracked address's `(AddressType, AddressHash)` via `address_bytes_from_script` on
/// `validateaddress.scriptPubKey`, and for P2PK addresses cross-checks against the raw funding
/// transaction's own P2PK output script.
fn resolved_addresses(fixture: &Value) -> HashMap<String, (AddressType, AddressHash)> {
    let addresses = fixture["rpc"]["addresses"].as_object().expect("rpc.addresses object");
    let raw_txs =
        fixture["rpc"]["rawtransactions"].as_object().expect("rpc.rawtransactions object");

    let mut by_addr = HashMap::new();
    let mut saw_p2pkh = false;
    let mut saw_p2sh = false;
    let mut saw_p2pk_compressed = false;
    let mut saw_p2pk_uncompressed = false;

    for (label, entry) in addresses {
        let addr = as_str(entry, "address").to_string();
        let kind = as_str(entry, "script_kind");
        let validate = &entry["validateaddress"];
        assert_eq!(validate["isvalid"].as_bool(), Some(true), "{label}: invalid address");
        assert_eq!(as_str(validate, "address"), addr);

        // Core: v24.0.7 src/index/addressindex_util.cpp:12-28
        let spk = parse_hex(as_str(validate, "scriptPubKey"));
        let (addr_type, hash_bytes) = address_bytes_from_script(&spk)
            .unwrap_or_else(|| panic!("{label}: address_bytes_from_script returned None"));
        let hash = AddressHash::new(hash_bytes);

        match kind {
            "p2pkh" => {
                assert_eq!(addr_type, AddressType::P2pkOrP2pkh, "{label}");
                saw_p2pkh = true;
            }
            "p2sh" => {
                assert_eq!(addr_type, AddressType::P2sh, "{label}");
                saw_p2sh = true;
            }
            "p2pk_compressed" | "p2pk_uncompressed" => {
                assert_eq!(addr_type, AddressType::P2pkOrP2pkh, "{label}");
                let expected_script_len = if kind == "p2pk_compressed" {
                    saw_p2pk_compressed = true;
                    35
                } else {
                    saw_p2pk_uncompressed = true;
                    67
                };
                // Core: v24.0.7 src/script/script.cpp:222-234; src/index/addressindex_util.cpp:20-22
                let deltas = entry["getaddressdeltas"].as_array().expect("deltas array");
                let funding_delta = deltas
                    .iter()
                    .find(|d| as_i64(d, "satoshis") > 0)
                    .unwrap_or_else(|| panic!("{label}: no positive funding delta"));
                let fund_txid = as_str(funding_delta, "txid");
                let fund_vout = as_u32(funding_delta, "index") as usize;
                let fund_tx = raw_txs
                    .get(fund_txid)
                    .unwrap_or_else(|| panic!("{label}: missing raw tx {fund_txid}"));
                let out_script =
                    parse_hex(as_str(&fund_tx["vout"][fund_vout]["scriptPubKey"], "hex"));
                assert_eq!(
                    out_script.len(),
                    expected_script_len,
                    "{label}: unexpected P2PK script length"
                );
                let (p2pk_type, p2pk_hash) = address_bytes_from_script(&out_script)
                    .unwrap_or_else(|| panic!("{label}: P2PK script not recognized"));
                assert_eq!(
                    (p2pk_type, AddressHash::new(p2pk_hash)),
                    (addr_type, hash),
                    "{label}: P2PK script must resolve to the same type and Hash160 as its address"
                );
            }
            other => panic!("unexpected script_kind `{other}` for {label}"),
        }

        let prev = by_addr.insert(addr.clone(), (addr_type, hash));
        assert!(prev.is_none(), "duplicate address {addr}");
    }

    assert!(saw_p2pkh, "missing P2PKH address in fixture");
    assert!(saw_p2sh, "missing P2SH address in fixture");
    assert!(saw_p2pk_compressed, "missing compressed P2PK address in fixture");
    assert!(saw_p2pk_uncompressed, "missing uncompressed P2PK address in fixture");
    by_addr
}

#[test]
fn core_v24_address_and_unspent_index_rows() {
    let fixture = load_fixture();

    let by_addr = resolved_addresses(&fixture);
    let rows = fixture["rows"]["addressindex"].as_array().expect("rows.addressindex array");
    assert_strictly_sorted_keys(rows, "addressindex");

    // Decode and round-trip every `a` and `u` row written by Core.
    // Core: v24.0.7 src/index/addressindex.cpp:18-19, :31-44
    type DeltaKeyTuple = (AddressType, AddressHash, i32, u32, Txid, u32, bool);
    type UnspentKeyTuple = (AddressType, AddressHash, Txid, u32);

    let mut decoded_a: HashMap<DeltaKeyTuple, i64> = HashMap::new();
    let mut decoded_u: HashMap<UnspentKeyTuple, AddressUnspentValue> = HashMap::new();
    let mut a_count = 0usize;
    let mut u_count = 0usize;

    for row in rows {
        let (key_bytes, val_bytes) = decode_row_bytes(row);
        match key_bytes[0] {
            // Core: v24.0.7 src/index/addressindex.cpp:18, :33;
            // src/index/addressindex_types.h:130-155
            b'a' => {
                a_count += 1;
                let payload = &key_bytes[1..];
                let key = AddressIndexKey::decode(payload)
                    .unwrap_or_else(|err| panic!("decode `a` key: {err}"));
                assert_eq!(key.encode().as_slice(), payload, "`a` key round-trip mismatch");

                // Core: v24.0.7 src/index/addressindex_types.h:177-232
                let iter_key = AddressIndexIteratorKey {
                    address_type: key.address_type,
                    address_bytes: key.address_bytes,
                };
                assert_eq!(iter_key.encode().as_slice(), &payload[..AddressIndexIteratorKey::LEN]);
                let height_key = AddressIndexIteratorHeightKey {
                    address_type: key.address_type,
                    address_bytes: key.address_bytes,
                    block_height: key.block_height,
                };
                assert_eq!(
                    height_key.encode().as_slice(),
                    &payload[..AddressIndexIteratorHeightKey::LEN]
                );

                // Core: v24.0.7 src/index/addressindex.cpp:32-34, :68-74
                let amount = decode_history_value(&val_bytes)
                    .unwrap_or_else(|err| panic!("decode `a` value: {err}"));
                assert_eq!(
                    encode_history_value(amount).as_slice(),
                    val_bytes.as_slice(),
                    "`a` value round-trip mismatch"
                );

                let tuple = (
                    key.address_type,
                    key.address_bytes,
                    key.block_height,
                    key.block_tx_pos,
                    key.tx_hash,
                    key.tx_index,
                    key.tx_spent,
                );
                assert!(decoded_a.insert(tuple, amount).is_none(), "duplicate `a` row {key:?}");
            }
            // Core: v24.0.7 src/index/addressindex.cpp:19, :40-42;
            // src/index/addressindex_types.h:260-306
            b'u' => {
                u_count += 1;
                let payload = &key_bytes[1..];
                let key = AddressUnspentKey::decode(payload)
                    .unwrap_or_else(|err| panic!("decode `u` key: {err}"));
                assert_eq!(key.encode().as_slice(), payload, "`u` key round-trip mismatch");

                let value = AddressUnspentValue::decode(&val_bytes)
                    .unwrap_or_else(|err| panic!("decode `u` value: {err}"));
                assert_eq!(value.encode(), val_bytes, "`u` value round-trip mismatch");
                assert!(!value.is_null(), "stored `u` row must not be null");

                let tuple = (key.address_type, key.address_bytes, key.tx_hash, key.tx_index);
                assert!(decoded_u.insert(tuple, value).is_none(), "duplicate `u` row {key:?}");
            }
            other => panic!("unexpected prefix 0x{other:02x} in addressindex rows"),
        }
    }
    assert_eq!(a_count + u_count, rows.len());
    assert!(a_count > 0, "expected non-empty `a` rows");
    assert!(u_count > 0, "expected non-empty `u` rows");

    // Cross-check every `a` and `u` row against RPC answers and check completeness.
    // Core: v24.0.7 src/rpc/node.cpp:468-804 (getaddressutxos, getaddressdeltas,
    // getaddressbalance, getaddresstxids)
    let addresses = fixture["rpc"]["addresses"].as_object().expect("rpc.addresses object");

    let mut matched_a: HashSet<DeltaKeyTuple> = HashSet::new();
    let mut matched_u: HashSet<UnspentKeyTuple> = HashSet::new();
    let mut rpc_delta_count = 0usize;
    let mut rpc_utxo_count = 0usize;
    let mut saw_spending_delta = false;
    let mut saw_receiving_delta = false;

    for (label, entry) in addresses {
        let addr = as_str(entry, "address");
        let (addr_type, addr_hash) = by_addr[addr];

        // Check `a` rows against `getaddressdeltas`.
        let deltas = entry["getaddressdeltas"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: missing getaddressdeltas"));
        let mut expected_txids_ordered: Vec<String> = Vec::new();
        let mut seen_txids: BTreeSet<(i32, String)> = BTreeSet::new();
        let mut balance_sum = 0i64;
        let mut received_sum = 0i64;

        for delta in deltas {
            rpc_delta_count += 1;
            assert_eq!(as_str(delta, "address"), addr, "{label}: delta address mismatch");
            let satoshis = as_i64(delta, "satoshis");
            let txid_hex = as_str(delta, "txid");
            let tx_hash = parse_txid(txid_hex);
            let tx_index = as_u32(delta, "index");
            let block_tx_pos = as_u32(delta, "blockindex");
            let block_height = as_i32(delta, "height");
            let tx_spent = satoshis < 0;
            if tx_spent {
                saw_spending_delta = true;
            } else {
                saw_receiving_delta = true;
            }

            let tuple =
                (addr_type, addr_hash, block_height, block_tx_pos, tx_hash, tx_index, tx_spent);
            let row_amount = decoded_a
                .get(&tuple)
                .unwrap_or_else(|| panic!("{label}: missing `a` row for delta {delta}"));
            assert_eq!(*row_amount, satoshis, "{label}: `a` row amount mismatch for {delta}");
            assert!(matched_a.insert(tuple), "{label}: duplicate RPC delta {delta}");

            balance_sum += satoshis;
            if satoshis > 0 {
                received_sum += satoshis;
            }
            if seen_txids.insert((block_height, txid_hex.to_string())) {
                expected_txids_ordered.push(txid_hex.to_string());
            }
        }

        // Cross-check `getaddresstxids` and `getaddressbalance` against `getaddressdeltas`.
        // Core: v24.0.7 src/rpc/node.cpp:697-719, :780-802
        let rpc_txids: Vec<String> = entry["getaddresstxids"]
            .as_array()
            .expect("getaddresstxids array")
            .iter()
            .map(|v| v.as_str().expect("txid string").to_string())
            .collect();
        assert_eq!(rpc_txids, expected_txids_ordered, "{label}: getaddresstxids mismatch");

        let balance = &entry["getaddressbalance"];
        assert_eq!(as_i64(balance, "balance"), balance_sum, "{label}: balance mismatch");
        assert_eq!(as_i64(balance, "received"), received_sum, "{label}: received mismatch");

        // Check `u` rows against `getaddressutxos`.
        // Core: v24.0.7 src/rpc/node.cpp:523-538
        let utxos = entry["getaddressutxos"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: missing getaddressutxos"));
        for utxo in utxos {
            rpc_utxo_count += 1;
            assert_eq!(as_str(utxo, "address"), addr, "{label}: utxo address mismatch");
            let tx_hash = parse_txid(as_str(utxo, "txid"));
            let tx_index = as_u32(utxo, "outputIndex");
            let satoshis = as_i64(utxo, "satoshis");
            let script = parse_hex(as_str(utxo, "script"));
            let height = as_i32(utxo, "height");

            let tuple = (addr_type, addr_hash, tx_hash, tx_index);
            let row_val = decoded_u
                .get(&tuple)
                .unwrap_or_else(|| panic!("{label}: missing `u` row for utxo {utxo}"));
            assert_eq!(row_val.amount, satoshis, "{label}: `u` amount mismatch");
            assert_eq!(row_val.tx_script, script, "{label}: `u` script mismatch");
            assert_eq!(row_val.block_height, height, "{label}: `u` height mismatch");
            assert!(matched_u.insert(tuple), "{label}: duplicate RPC utxo {utxo}");
        }
    }

    assert!(saw_receiving_delta, "expected at least one receiving `a` row");
    assert!(saw_spending_delta, "expected at least one spending `a` row");
    assert_eq!(a_count, rpc_delta_count, "`a` row count must match RPC delta count");
    assert_eq!(matched_a.len(), decoded_a.len(), "unchecked `a` rows remain");
    assert_eq!(u_count, rpc_utxo_count, "`u` row count must match RPC utxo count");
    assert_eq!(matched_u.len(), decoded_u.len(), "unchecked `u` rows remain");
}

#[test]
fn core_v24_spent_index_rows() {
    let fixture = load_fixture();
    let rows = fixture["rows"]["spentindex"].as_array().expect("rows.spentindex array");
    assert_strictly_sorted_keys(rows, "spentindex");

    let spentinfo = fixture["rpc"]["spentinfo"].as_object().expect("rpc.spentinfo object");
    let raw_txs =
        fixture["rpc"]["rawtransactions"].as_object().expect("rpc.rawtransactions object");

    // Decode and round-trip every `p` row written by Core.
    // Core: v24.0.7 src/index/spentindex.cpp:20, :35; src/index/spentindex_types.h:38, :75-78
    let mut decoded_p: HashMap<SpentIndexKey, SpentIndexValue> = HashMap::new();
    for row in rows {
        let (key_bytes, val_bytes) = decode_row_bytes(row);
        assert_eq!(key_bytes[0], b'p', "unexpected prefix in spentindex row");

        let key_payload = &key_bytes[1..];
        let key = SpentIndexKey::decode(key_payload)
            .unwrap_or_else(|err| panic!("decode `p` key: {err}"));
        assert_eq!(key.encode().as_slice(), key_payload, "`p` key round-trip mismatch");

        let value = SpentIndexValue::decode(&val_bytes)
            .unwrap_or_else(|err| panic!("decode `p` value: {err}"));
        assert_eq!(
            value.encode().as_slice(),
            val_bytes.as_slice(),
            "`p` value round-trip mismatch"
        );

        assert!(decoded_p.insert(key, value).is_none(), "duplicate `p` row {key:?}");
    }

    assert!(!decoded_p.is_empty(), "expected non-empty `p` rows");

    // Cross-check every spent outpoint against `getspentinfo` and the spent output's
    // `getrawtransaction` value and scriptPubKey.
    // Core: v24.0.7 src/rpc/node.cpp:806-880; src/index/spentindex.cpp:101-115;
    // src/index/addressindex_util.cpp:12-28
    let mut matched: HashSet<SpentIndexKey> = HashSet::new();
    let mut saw_p2pk_or_p2pkh = false;
    let mut saw_p2sh = false;
    let mut saw_type_zero = false;

    for (label, entry) in spentinfo {
        let out_txid_hex = as_str(entry, "txid");
        let out_index = as_u32(entry, "index");
        let key = SpentIndexKey {
            txid: parse_txid(out_txid_hex),
            index: out_index,
        };
        let row_val = decoded_p
            .get(&key)
            .unwrap_or_else(|| panic!("{label}: missing `p` row for spent outpoint"));

        let rpc_res = &entry["result"];
        assert_eq!(
            row_val.txid,
            parse_txid(as_str(rpc_res, "txid")),
            "{label}: spending txid mismatch"
        );
        assert_eq!(
            row_val.input_index,
            as_u32(rpc_res, "index"),
            "{label}: spending input index mismatch"
        );
        assert_eq!(row_val.height, as_i32(rpc_res, "height"), "{label}: spending height mismatch");

        let prev_tx = raw_txs
            .get(out_txid_hex)
            .unwrap_or_else(|| panic!("{label}: missing raw tx {out_txid_hex}"));
        let prev_out = &prev_tx["vout"][out_index as usize];
        let expected_amount = duffs_from_dash(&prev_out["value"]);
        assert_eq!(as_i64(prev_out, "valueSat"), expected_amount, "{label}: valueSat mismatch");
        assert_eq!(row_val.amount, expected_amount, "{label}: spent amount mismatch");

        let prev_script_hex = as_str(&prev_out["scriptPubKey"], "hex");
        let prev_script = parse_hex(prev_script_hex);
        assert_eq!(prev_script.len() * 2, prev_script_hex.len(), "{label}: bad script hex");
        match address_bytes_from_script(&prev_script) {
            Some((addr_type, bytes)) => {
                assert_eq!(row_val.address_type, addr_type, "{label}: address_type mismatch");
                assert_eq!(
                    row_val.address_hash,
                    AddressHash::new(bytes),
                    "{label}: address_hash mismatch"
                );
                match addr_type {
                    AddressType::P2pkOrP2pkh => saw_p2pk_or_p2pkh = true,
                    AddressType::P2sh => saw_p2sh = true,
                    AddressType::Unknown => unreachable!("address_bytes_from_script returned Some"),
                }
            }
            None => {
                // Core: v24.0.7 src/index/addressindex_util.cpp:23-26;
                // src/index/spentindex.cpp:106-112
                assert_eq!(
                    row_val.address_type,
                    AddressType::Unknown,
                    "{label}: non-standard script must have AddressType::Unknown"
                );
                assert_eq!(
                    row_val.address_hash,
                    AddressHash::new([0; AddressHash::LEN]),
                    "{label}: type 0 spent row must have a null hash"
                );
                saw_type_zero = true;
            }
        }

        assert!(matched.insert(key), "{label}: duplicate spentinfo entry");
    }

    assert!(saw_p2pk_or_p2pkh, "expected P2PK/P2PKH spent row");
    assert!(saw_p2sh, "expected P2SH spent row");
    assert!(saw_type_zero, "expected type-0 (non-standard) spent row");
    assert_eq!(rows.len(), spentinfo.len(), "`p` row count must match getspentinfo count");
    assert_eq!(matched.len(), decoded_p.len(), "unchecked `p` rows remain");
}

#[test]
fn core_v24_timestamp_index_rows() {
    let fixture = load_fixture();
    let rows = fixture["rows"]["timestampindex"].as_array().expect("rows.timestampindex array");
    assert_strictly_sorted_keys(rows, "timestampindex");

    let rpc_hashes = fixture["rpc"]["getblockhashes"]["hashes"]
        .as_array()
        .expect("rpc.getblockhashes.hashes array");
    let headers = fixture["rpc"]["blockheaders"].as_object().expect("rpc.blockheaders object");

    // Decode and round-trip every `s` row written by Core.
    // Core: v24.0.7 src/index/timestampindex.cpp:13, :20-23, :57-67;
    // src/index/timestampindex_types.h:14-72
    let mut decoded_keys: Vec<TimestampKey> = Vec::with_capacity(rows.len());
    for row in rows {
        let (key_bytes, val_bytes) = decode_row_bytes(row);
        assert_eq!(key_bytes[0], b's', "unexpected prefix in timestampindex row");

        let key_payload = &key_bytes[1..];
        let key =
            TimestampKey::decode(key_payload).unwrap_or_else(|err| panic!("decode `s` key: {err}"));
        assert_eq!(key.encode().as_slice(), key_payload, "`s` key round-trip mismatch");
        assert_eq!(
            timestamp_iterator_key(key.time).as_slice(),
            &key_payload[..4],
            "`s` iterator prefix mismatch"
        );
        assert_eq!(
            val_bytes.as_slice(),
            TIMESTAMP_VALUE,
            "`s` value must be Core's serialized `true` (0x01)"
        );

        decoded_keys.push(key);
    }

    assert!(!decoded_keys.is_empty(), "expected non-empty `s` rows");
    assert_eq!(
        decoded_keys.len(),
        rpc_hashes.len(),
        "`s` row count must match getblockhashes count"
    );
    assert_eq!(decoded_keys.len(), headers.len(), "`s` row count must match blockheaders count");
    let mut heights: Vec<i64> = headers.values().map(|h| as_i64(h, "height")).collect();
    heights.sort_unstable();
    assert_eq!(
        heights,
        (1..=heights.len() as i64).collect::<Vec<_>>(),
        "blockheaders must hold each height from 1 to the tip once"
    );

    // Core's `getblockhashes` iterates `timestampindex` in LevelDB key order (time BE, then hash).
    // Core: v24.0.7 src/index/timestampindex.cpp:25-42; src/rpc/blockchain.cpp:536-576
    let mut by_time: BTreeMap<u32, Vec<BlockHash>> = BTreeMap::new();
    for (key, rpc_hash_val) in decoded_keys.iter().zip(rpc_hashes.iter()) {
        let rpc_hash_hex = rpc_hash_val.as_str().expect("block hash string");
        let expected_hash = parse_block_hash(rpc_hash_hex);
        assert_eq!(key.hash, expected_hash, "timestampindex hash/order mismatch");

        let header = headers
            .get(rpc_hash_hex)
            .unwrap_or_else(|| panic!("missing getblockheader for {rpc_hash_hex}"));
        let expected_time = as_u32(header, "time");
        assert_eq!(key.time, expected_time, "timestampindex time mismatch for {rpc_hash_hex}");
        by_time.entry(key.time).or_default().push(key.hash);
    }

    assert!(
        by_time.values().any(|hashes| hashes.len() >= 2),
        "expected at least one shared timestamp exercising uint256 tie-breaking"
    );
}
