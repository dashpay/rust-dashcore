//! US-INT-06: every REST endpoint in every format, byte for byte as on dashd v24.0.7, and
//! US-NODE-12: the log categories switched at run time, and the form of the log's lines.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::mine::{hex, parse_hex, spend, txid};
use common::pair::{Pair, diff_chunks_closing, empty_warnings, exchange, field, post_with, replay};
use common::peer::hash_hex;
use common::recorded::recorded_run;
use dash_args::univalue::SettingsValue as UniValue;
use dash_types::Numeric as _;

const FORMATS: [&str; 3] = ["bin", "hex", "json"];

/// A reply that lists the mempool, with the transactions in order. dashd lists them in the order of
/// a hash table with a random salt.
// Core: v24.0.7 src/rpc/mempool.cpp MempoolToJSON
fn in_order(reply: &[u8]) -> Option<(&str, UniValue)> {
    // `exchange` marks the end of the connection, which every request here asks for.
    let reply = std::str::from_utf8(reply).ok()?.strip_suffix("<closed>")?;
    let (head, body) = reply.split_once("\r\n\r\n")?;
    let mut list = UniValue::read(body.as_bytes())?;
    match &mut list {
        UniValue::Arr(txids) => txids.sort_by_cached_key(UniValue::write),
        UniValue::Obj(fields) => match fields.iter_mut().find(|(key, _)| key == "txids") {
            Some((_, UniValue::Arr(txids))) => txids.sort_by_cached_key(UniValue::write),
            _ => fields.sort_by_cached_key(|(txid, _)| txid.clone()),
        },
        _ => return None,
    }
    Some((head, list))
}

/// Two lists of the mempool that differ in their order at most. A refusal is no list.
fn same_list(theirs: &[u8], ours: &[u8]) -> bool {
    in_order(theirs).is_some_and(|theirs| in_order(ours) == Some(theirs))
}

#[test]
fn only_the_order_of_a_mempool_list_is_ignored() {
    let same = |a: &str, b: &str| {
        let [a, b] = [a, b].map(|body| format!("HTTP/1.1 200 OK\r\n\r\n{body}<closed>"));
        same_list(a.as_bytes(), b.as_bytes())
    };
    assert!(same(r#"["a","b"]"#, r#"["b","a"]"#));
    assert!(same(r#"{"a":{"x":1},"b":{"x":2}}"#, r#"{"b":{"x":2},"a":{"x":1}}"#));
    assert!(same(
        r#"{"txids":["a","b"],"mempool_sequence":3}"#,
        r#"{"txids":["b","a"],"mempool_sequence":3}"#
    ));
    assert!(!same("one refusal", "another refusal"));
    assert!(!same_list(b"", b"<closed>"));
    assert!(!same(r#"["a","b"]"#, r#"["a"]"#));
    assert!(!same(r#"{"a":{"x":1,"y":2}}"#, r#"{"a":{"y":2,"x":1}}"#));
    assert!(!same(
        r#"{"txids":["a"],"mempool_sequence":3}"#,
        r#"{"mempool_sequence":3,"txids":["a"]}"#
    ));
}

/// One request to both nodes; dashd's status code.
fn same(pair: &mut Pair, method: &str, path: &str, body: &[u8]) -> u16 {
    pair.count += 1;
    let request = if method == "GET" {
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").into_bytes()
    } else {
        post_with(path, "HTTP/1.1", "Connection: close\r\n", body)
    };
    let [theirs, ours] = pair.ports.map(|port| exchange(port, &request));
    // `chaininfo` carries the warnings, which only dashd's release candidates have.
    let same = theirs == ours
        || (path.contains("chaininfo") && empty_warnings(&theirs) == empty_warnings(&ours))
        || (path.contains("mempool/contents.json") && same_list(&theirs, &ours));
    if !same {
        let show = |bytes: &[u8]| bytes[..bytes.len().min(1500)].escape_ascii().to_string();
        pair.failures.push(format!(
            "{method} {path}:\n  dashd  {}\n  rdashd {}",
            show(&theirs),
            show(&ours)
        ));
    }
    let status = std::str::from_utf8(&theirs[9..12]).unwrap();
    if path.contains("mempool/contents.json") && status == "200" {
        assert!(in_order(&theirs).is_some(), "{path}: no list of the mempool");
    }
    status.parse().unwrap_or_else(|_| panic!("{path}: dashd's status {status:?}"))
}

fn get(pair: &mut Pair, path: &str) -> u16 {
    same(pair, "GET", &format!("/rest/{path}"), &[])
}

/// `path` in every format and in none; it must be found in each of the three.
fn found(pair: &mut Pair, path: &str, query: &str) {
    for format in FORMATS {
        assert_eq!(get(pair, &format!("{path}.{format}{query}")), 200, "{path}.{format}{query}");
    }
    for ending in ["", ".", ".txt", ".JSON"] {
        get(pair, &format!("{path}{ending}{query}"));
    }
}

fn text(value: &UniValue) -> &str {
    let UniValue::Str(text) = value else {
        panic!("{value:?}")
    };
    text
}

/// The serialized `getutxos` request for `outpoints`.
fn utxo_request(check_mempool: u8, outpoints: &[([u8; 32], u32)]) -> Vec<u8> {
    let mut out = vec![check_mempool, u8::try_from(outpoints.len()).unwrap()];
    for (txid, vout) in outpoints {
        out.extend(txid);
        out.extend(vout.to_le_bytes());
    }
    out
}

/// Every endpoint on a chain with a spent coin and two transactions in the mempool, with the
/// requests that each one refuses.
// Core: v24.0.7 src/rest.cpp:1048-1064
#[test]
fn rest_endpoints_and_refusals_are_dashds() {
    let mut pair = Pair::start(&["-rest", "-blockfilterindex=1", "-acceptnonstdtxn=1"]);
    pair.mock_now();
    pair.both("mine", "generatetodescriptor", r#"[110, "raw(51)"]"#);
    let UniValue::Arr(hashes) = pair.result("mine") else {
        panic!("generatetodescriptor")
    };
    let coin = |pair: &mut Pair, n: usize| {
        pair.both("block", "getblock", &format!("[{}, 2]", hashes[n].write()));
        let UniValue::Arr(txs) = field(&pair.result("block"), "tx") else {
            panic!("getblock")
        };
        let mut id: [u8; 32] = parse_hex(text(&field(&txs[0], "txid"))).try_into().unwrap();
        id.reverse();
        (id, 0)
    };
    let coins = [coin(&mut pair, 0), coin(&mut pair, 1)];
    // Four outputs each: smaller transactions are refused.
    let confirmed = spend(&[coins[0]], &[100_000_000, 200_000_000, 1_000_000, 1_000_000]);
    let first = spend(&[coins[1]], &[300_000_000, 1_000_000, 1_000_000, 1_000_000]);
    let second = spend(&[(txid(&first), 0)], &[296_000_000, 1_000_000, 1_000_000, 1_000_000]);
    let send = |pair: &mut Pair, name: &str, tx: &[u8]| {
        pair.both(name, "sendrawtransaction", &format!(r#"["{}", 0]"#, hex(tx)));
        assert_eq!(text(&pair.result(name)), hash_hex(&txid(tx)), "{name}: {}", pair.body(name));
    };
    send(&mut pair, "confirmed", &confirmed);
    pair.both("tip", "generatetodescriptor", r#"[1, "raw(51)"]"#);
    send(&mut pair, "first", &first);
    send(&mut pair, "second", &second);
    let pools = pair.ports.map(|port| {
        let reply = common::pair::reply_on(port, "getrawmempool", "[]");
        let UniValue::Arr(mut txids) = field(&reply, "result") else {
            panic!("{reply:?}")
        };
        txids.sort_by_cached_key(UniValue::write);
        txids
    });
    assert!(pools[0] == pools[1] && pools[0].len() == 2, "{pools:?}");
    let tip = match pair.result("tip") {
        UniValue::Arr(hashes) => text(&hashes[0]).to_owned(),
        other => panic!("{other:?}"),
    };
    // The filter index follows the chain on its own thread.
    common::net::wait_for("the filter indexes", 60, || {
        pair.ports.iter().all(|port| {
            let info = common::pair::reply_on(*port, "getindexinfo", "[]");
            info.write().contains(r#""best_block_height":111"#)
        })
    });

    let old = text(&hashes[0]).to_owned();
    let missing = "ab".repeat(32);
    for block in [&tip, &old] {
        found(&mut pair, &format!("block/{block}"), "");
        found(&mut pair, &format!("block/notxdetails/{block}"), "");
        found(&mut pair, &format!("blockfilter/basic/{block}"), "");
        for count in ["", "?count=1", "?count=5", "?count=2000", "?count=5&count=6", "?x=1"] {
            found(&mut pair, &format!("headers/{block}"), count);
            found(&mut pair, &format!("blockfilterheaders/basic/{block}"), count);
        }
        assert_eq!(get(&mut pair, &format!("deploymentinfo/{block}.json")), 200);
    }
    for tx in [&confirmed, &first, &second] {
        let id = hash_hex(&txid(tx));
        // Without a transaction index only those in the mempool are found.
        for format in FORMATS {
            get(&mut pair, &format!("tx/{id}.{format}"));
        }
    }
    let pooled = hash_hex(&txid(&first));
    found(&mut pair, &format!("tx/{pooled}"), "");
    for height in [0, 1, 111] {
        found(&mut pair, &format!("blockhashbyheight/{height}"), "");
    }
    for path in ["chaininfo", "deploymentinfo", "mempool/info", "mempool/contents"] {
        assert_eq!(get(&mut pair, &format!("{path}.json")), 200, "{path}");
        for ending in ["", ".bin", ".hex", "/", "/.json", ".json?x=1", "x.json"] {
            get(&mut pair, &format!("{path}{ending}"));
        }
    }
    for verbose in ["true", "false", "TRUE", ""] {
        for sequence in ["true", "false", "1"] {
            let query = format!("?verbose={verbose}&mempool_sequence={sequence}");
            get(&mut pair, &format!("mempool/contents.json{query}"));
        }
        get(&mut pair, &format!("mempool/contents.json?verbose={verbose}"));
    }

    // Outputs: unspent, spent, spent in the mempool, created there, and unknown.
    let outpoints = [
        (txid(&confirmed), 0),
        (txid(&confirmed), 9),
        coins[0],
        coins[1],
        (txid(&first), 0),
        (txid(&second), 0),
        ([0xab; 32], 0),
    ];
    let uri = |outpoints: &[([u8; 32], u32)]| {
        let parts: Vec<_> =
            outpoints.iter().map(|(id, vout)| format!("{}-{vout}", hash_hex(id))).collect();
        parts.join("/")
    };
    for check in [0_u8, 1] {
        let prefix = ["getutxos/", "getutxos/checkmempool/"][usize::from(check)];
        for outpoint in outpoints {
            found(&mut pair, &format!("{prefix}{}", uri(&[outpoint])), "");
        }
        found(&mut pair, &format!("{prefix}{}", uri(&outpoints)), "");
        get(&mut pair, &format!("{prefix}{}.json", uri(&[outpoints[0]; 15])));
        get(&mut pair, &format!("{prefix}{}.json", uri(&[outpoints[0]; 16])));
        let request = utxo_request(check, &outpoints);
        for (format, body) in [("bin", request.clone()), ("hex", hex(&request).into_bytes())] {
            same(&mut pair, "POST", &format!("/rest/getutxos.{format}"), &body);
            let cut = &body[..body.len() - 3];
            for body in [cut, b"", b"{\"checkmempool"] {
                same(&mut pair, "POST", &format!("/rest/getutxos.{format}"), body);
            }
            let both = format!("/rest/getutxos/{}.{format}", uri(&outpoints[..1]));
            same(&mut pair, "POST", &both, &body);
        }
        same(&mut pair, "POST", "/rest/getutxos.json", &request);
        // Core reads the body as a string with its length first, so it takes under 253 bytes.
        let short = utxo_request(check, &outpoints[1..]);
        for (format, body) in [("bin", short.clone()), ("hex", hex(&short).into_bytes())] {
            assert_eq!(same(&mut pair, "POST", &format!("/rest/getutxos.{format}"), &body), 200);
        }
    }
    for bad in ["", "checkmempool", "x-0", "-", "ab-0", "ab-", "ab--1", "ab-4294967296"] {
        let bad = bad.replace("ab", &missing);
        for format in FORMATS {
            get(&mut pair, &format!("getutxos/{bad}.{format}"));
        }
    }

    for endpoint in [
        "tx/",
        "block/",
        "block/notxdetails/",
        "headers/",
        "headers/5/",
        "blockfilter/basic/",
        "blockfilter/v0/",
        "blockfilter/",
        "blockfilterheaders/basic/",
        "blockfilterheaders/v0/",
        "blockfilterheaders/",
        "blockfilterheaders/basic/5/",
        "blockhashbyheight/",
        "deploymentinfo/",
        "mempool/",
        "nosuch/",
        "",
    ] {
        for argument in [
            "",
            "x",
            &missing,
            &tip[1..],
            &format!("{tip}%"),
            &format!("{tip}/{tip}"),
            &tip,
            "-1",
            "112",
            "1000000",
            "99999999999999999999",
            "+1",
            " 1",
            "%31",
        ] {
            for format in FORMATS {
                get(&mut pair, &format!("{endpoint}{}.{format}", argument.replace(' ', "%20")));
            }
        }
    }
    for count in ["0", "-1", "2001", "x", "", "1x", "99999999999999999999", "%35"] {
        for endpoint in ["headers", "blockfilterheaders/basic"] {
            get(&mut pair, &format!("{endpoint}/{tip}.json?count={count}"));
        }
    }
    for path in ["block", "headers", "chaininfo.json"] {
        same(&mut pair, "POST", &format!("/rest/{path}"), b"x");
    }
    assert!(pair.count > 1_000, "{}", pair.count);
    pair.finish();
}

/// Blocks with special transactions, their transactions and filters, on a recorded chain with
/// every index; then without `-rest`.
#[test]
fn rest_serves_a_recorded_chain_as_dashd_does() {
    let run = recorded_run("feature_asset_locks");
    let args = run.args();
    let options = ["-rest", "-txindex=1", "-blockfilterindex=1"];
    let mut pair = Pair::start(&[&args[..], &options].concat());
    replay(&mut pair, &run, 1..=run.tip());
    common::net::wait_for("the indexes", 120, || {
        pair.ports.iter().all(|port| {
            let info = common::pair::reply_on(*port, "getindexinfo", "[]").write();
            info.matches(&format!(r#""best_block_height":{}"#, run.tip())).count() == 2
        })
    });
    let mut kinds = BTreeSet::new();
    let mut picked = 0;
    for height in 1..=run.tip() {
        let bytes = parse_hex(&run.blocks[height - 1]);
        let block = dash_consensus::primitives::decode_block(&mut bytes.as_slice()).unwrap();
        let block = block.into_value();
        let new: Vec<_> = block.txs().iter().map(|tx| tx.tx_type().to_base()).collect();
        // Every block with more than a coinbase, up to a bound, and the first of each type.
        let unseen = new.iter().filter(|kind| kinds.insert(**kind)).count() > 0;
        if !unseen && (block.txs().len() == 1 || picked >= 60) {
            continue;
        }
        picked += 1;
        let hash = run.hash(height);
        for format in FORMATS {
            for path in ["block/", "block/notxdetails/", "blockfilter/basic/", "headers/"] {
                assert_eq!(get(&mut pair, &format!("{path}{hash}.{format}")), 200, "{height}");
            }
            for tx in block.txs() {
                let id = hash_hex(&tx.txid().to_lendian());
                assert_eq!(get(&mut pair, &format!("tx/{id}.{format}")), 200, "{height} {id}");
            }
        }
    }
    assert!(kinds.len() >= 5 && picked >= 30, "{kinds:?} in {picked} blocks");
    let mut from = 1;
    while from <= run.tip() {
        for format in FORMATS {
            for path in ["headers/", "blockfilterheaders/basic/"] {
                let path = format!("{path}{}.{format}?count=2000", run.hash(from));
                assert_eq!(get(&mut pair, &path), 200);
            }
        }
        from += 2000;
    }
    pair.finish();

    let mut pair = Pair::start(&[]);
    for path in ["chaininfo.json", "tx/00.json", ""] {
        assert_eq!(get(&mut pair, path), 404);
    }
    pair.finish();
}

/// US-NODE-12: `logging` lists dashd's categories, and takes each one, all and none, on and off,
/// with dashd's answers.
#[test]
fn log_categories_change_as_on_dashd() {
    let mut pair = Pair::start(&["-debug=net", "-debug=llmq"]);
    pair.both("start", "logging", "[]");
    let UniValue::Obj(categories) = pair.result("start") else {
        panic!("logging")
    };
    let names: Vec<_> = categories.into_iter().map(|(name, _)| name).collect();
    for name in ["chainlocks", "coinjoin", "gobject", "instantsend", "llmq", "mnsync", "ehf"] {
        assert!(names.iter().any(|n| n == name), "{name} of {names:?}");
    }
    let extra = ["all", "none", "0", "1", "", "dash", "nosuch", "NET"];
    let mut calls = Vec::new();
    for name in names.iter().map(String::as_str).chain(extra) {
        for (method, params) in [
            ("logging", format!(r#"[["{name}"]]"#)),
            ("logging", format!(r#"[[],["{name}"]]"#)),
            ("logging", format!(r#"[["{name}"],["{name}"]]"#)),
            ("debug", format!(r#"["{name}"]"#)),
        ] {
            calls.push((format!("{method} {params}"), method, params));
        }
    }
    for params in [r#"[["net","nosuch"]]"#, r#"["net"]"#, "[[1]]", r#"[["net"],["llmq"],1]"#] {
        calls.push((format!("logging {params}"), "logging", params.to_owned()));
    }
    for params in [r#"["net+llmq"]"#, r#"["net+nosuch"]"#, "[]", "[1]"] {
        calls.push((format!("debug {params}"), "debug", params.to_owned()));
    }
    diff_chunks_closing(&mut pair, &calls);
    pair.both("end", "logging", "[]");
    pair.finish();
}

/// `debug.log`'s lines from byte `from` on that a block and RPC calls cause, with the wall clock's
/// digits, the worker's number and the coins cache's size masked.
fn log_lines(log: &Path, from: usize) -> Vec<String> {
    let bytes = std::fs::read(log).unwrap();
    let text = String::from_utf8(bytes[from..].to_vec()).unwrap();
    text.lines()
        .filter(|l| ["UpdateTip: ", "ThreadRPCServer "].iter().any(|what| l.contains(what)))
        .map(|line| {
            let stamp = line.find("Z ").filter(|_| line.starts_with("20")).unwrap_or(0);
            let (stamp, rest) = line.split_at(stamp);
            let stamp: String = stamp
                .chars()
                .map(|c| {
                    if c.is_ascii_digit() {
                        '0'
                    } else {
                        c
                    }
                })
                .collect();
            let mut out = stamp;
            let mut rest = rest;
            for mark in ["httpworker.", " cache="] {
                if let Some(at) = rest.find(mark) {
                    let (before, after) = rest.split_at(at + mark.len());
                    out.push_str(before);
                    let end = after.find([']', ' ']).unwrap_or(after.len());
                    out.extend(after[..end].chars().filter(|c| !c.is_ascii_digit()));
                    rest = &after[end..];
                }
            }
            // rdashd's chain work has a thread of its own (BL-1359).
            let line = out + rest;
            if line.contains(" UpdateTip: ") {
                line.replace("[   dashd-v]", "[httpworker.]")
            } else {
                line
            }
        })
        .collect()
}

/// US-NODE-12: a line's prefix under each option for it, the wording of the new tip's line, and
/// a category's lines only while it is on. Other lines that monitors look for are compared where
/// they arise: InstantSend's in `story_locks_diff.rs` and the sync's assets in `story_rpc_diff.rs`.
/// Open are ChainLocks (BL-1361) and a masternode's state, of which
/// `dashd-node/tests/dk1_dkg_dashd.rs` checks the first line only. `-logsourcelocations` stays
/// out: it names the source.
#[test]
fn log_lines_have_dashds_form() {
    for options in [
        &[][..],
        &["-logtimestamps=0"],
        &["-logtimemicros"],
        &["-logthreadnames"],
        &["-loglevelalways"],
        &["-logtimemicros", "-logthreadnames", "-loglevelalways"],
    ] {
        let mut pair = Pair::start(options);
        pair.mock_at(1_700_000_000);
        let logs = ["core", "ours"].map(|n| pair.home().join(n).join("regtest/debug.log"));
        let from =
            logs.each_ref().map(|log| usize::try_from(log.metadata().unwrap().len()).unwrap());
        for (name, method, params) in [
            ("off", "getblockcount", "[]"),
            ("on", "logging", r#"[["rpc"]]"#),
            ("mine", "generatetodescriptor", r#"[2, "raw(51)"]"#),
            ("switch off", "logging", r#"[[],["rpc"]]"#),
            ("off again", "getblockcount", "[]"),
        ] {
            pair.both(name, method, params);
        }
        pair.stop();
        let [theirs, ours] = [0, 1].map(|i| log_lines(&logs[i], from[i]));
        assert_eq!(ours, theirs, "{options:?}: rdashd's lines, then dashd's");
        let count = |what: &str| theirs.iter().filter(|l| l.contains(what)).count();
        assert_eq!((count("UpdateTip: "), count("getblockcount")), (2, 0), "{theirs:?}");
        assert!(count("generatetodescriptor") == 1, "{theirs:?}");
        pair.finish();
    }
}
