//! `rdashd -spv` RPC subset against the pinned regtest dashd (SB18 S3, T-RPC).
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;

use common::net::{NODE_ADDRESSES, json_str};
use common::spv::*;
use common::*;
use serde_json::{Value, json};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon about";

fn parse_reply(reply: &Reply) -> Result<Value, (i64, String)> {
    let body: Value = serde_json::from_str(&reply.body)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {} {}", reply.status, reply.body));
    if body["error"].is_null() {
        assert_eq!(reply.status, 200, "{}", reply.body);
        Ok(body["result"].clone())
    } else {
        Err((
            body["error"]["code"].as_i64().unwrap(),
            body["error"]["message"].as_str().unwrap().to_owned(),
        ))
    }
}

fn call_ok(node: &RpcNode, method: &str, params: &str) -> Value {
    parse_reply(&node.call(method, params))
        .unwrap_or_else(|e| panic!("spv {method} {params}: {e:?}"))
}

fn call_err(node: &RpcNode, method: &str, params: &str) -> (i64, String) {
    parse_reply(&node.call(method, params))
        .expect_err(&format!("spv {method} {params} unexpectedly succeeded"))
}

fn dashd_ok(server: &common::net::Node, method: &str, params: &str) -> Value {
    let raw = server.call(method, params).write();
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("dashd {method}: {e}: {raw}"))
}

fn dashd_err(server: &common::net::Node, method: &str, params: &str) -> (i64, String) {
    let err = server
        .try_call(method, params)
        .expect_err(&format!("dashd {method} {params} unexpectedly succeeded"));
    (err.code, err.message)
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn first_receive_wif() -> String {
    use key_wallet::bip32::{DerivationPath, ExtendedPrivKey};
    use key_wallet::{Mnemonic, Network};
    use std::str::FromStr as _;

    let mnemonic = Mnemonic::from_phrase(MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let master = ExtendedPrivKey::new_master(Network::Regtest, &*seed).unwrap();
    let path = DerivationPath::from_str("m/44'/1'/0'/0/0").unwrap();
    master.derive_priv(&path).unwrap().to_priv().to_wif()
}

fn wait_spv_synced(node: &RpcNode, height: i64) {
    wait_until(&format!("spv synced to {height}"), || {
        let info = call_ok(node, "getspvinfo", "[]");
        info["synced"] == json!(true)
            && info["headers"] == json!(height)
            && info["filters_committed"] == json!(height)
            && info["wallet_synced_height"] == json!(height)
    });
}

/// T-RPC (S3): every chain, network, pure-tx, control, util and hidden `getspvinfo` RPC compared
/// field by field against the regtest `dashd` it syncs from, plus reconnect id bump,
/// `sendrawtransaction` maxfeerate check and broadcast, and a dashd-side reorg.
#[test]
fn spv_rpc_subset_matches_regtest_dashd_and_follows_reorg() {
    let home = RetainedHome::new("spv-rpc-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);

    let mut server = filter_server(&home, 5);
    let conn = connect(&server);
    let node = RpcNode::start(home.path(), &datadir, &["-spv", "-debug=net", &conn]);

    // The wallet watches one address, for a block that the client downloads.
    let described = |text: &str| {
        let info = call_ok(&node, "getdescriptorinfo", &format!(r#"["{text}"]"#));
        info["descriptor"].as_str().unwrap().to_owned()
    };
    let first = format!(r#"["{}", [0, 0]]"#, described(&format!("pkh({TPUB}/0/*)")));
    let recv_addr = call_ok(&node, "deriveaddresses", &first)[0].as_str().unwrap().to_owned();
    call_ok(&node, "createwallet", r#"["watch", true, true, "", false, true, false]"#);
    let desc = described(&format!("addr({recv_addr})"));
    let import = format!(r#"[[{{"desc": "{desc}", "timestamp": 0}}]]"#);
    assert_eq!(call_ok(&node, "importdescriptors", &import)[0]["success"], json!(true));
    wait_spv_synced(&node, 5);

    // Mine height 6 to the wallet (creates a wallet-matched stored block and a coinbase UTXO),
    // then 100 more blocks to NODE_ADDRESSES[0] to mature it and create unmatched blocks.
    server.generate_to(1, &recv_addr);
    server.generate_to(100, NODE_ADDRESSES[0]);
    let tip_height = server.block_count();
    assert_eq!(tip_height, 106);
    wait_spv_synced(&node, tip_height);

    // 1. Control & hidden check.
    let help = call_ok(&node, "help", "[]");
    let help_text = help.as_str().unwrap();
    assert!(!help_text.contains("getspvinfo"), "getspvinfo must be hidden from help");
    assert!(call_ok(&node, "uptime", "[]").as_i64().unwrap() >= 0);
    assert!(call_ok(&node, "getrpcinfo", "[]")["active_commands"].is_array());
    assert!(call_ok(&node, "logging", "[]").is_object());

    // 2. Util commands: exact match with dashd.
    let validate_p = format!("[{}]", json_str(&recv_addr));
    assert_eq!(
        call_ok(&node, "validateaddress", &validate_p),
        dashd_ok(&server, "validateaddress", &validate_p)
    );
    let desc_p = format!(r#"["addr({recv_addr})"]"#);
    assert_eq!(
        call_ok(&node, "getdescriptorinfo", &desc_p),
        dashd_ok(&server, "getdescriptorinfo", &desc_p)
    );
    let pkh_desc_info = call_ok(&node, "getdescriptorinfo", &format!(r#"["pkh({TPUB}/0/*)"]"#));
    let pkh_desc = pkh_desc_info["descriptor"].as_str().unwrap();
    let derive_p = format!("[{}, [0, 1]]", json_str(pkh_desc));
    let derived = call_ok(&node, "deriveaddresses", &derive_p);
    assert_eq!(derived, dashd_ok(&server, "deriveaddresses", &derive_p));
    assert_eq!(derived[0].as_str().unwrap(), recv_addr);

    let multisig_p =
        r#"[1, ["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"]]"#;
    assert_eq!(
        call_ok(&node, "createmultisig", multisig_p),
        dashd_ok(&server, "createmultisig", multisig_p)
    );

    let wif = first_receive_wif();
    let sign_p = format!("[{},\"spv-rpc-check\"]", json_str(&wif));
    let sig = call_ok(&node, "signmessagewithprivkey", &sign_p);
    assert_eq!(sig, dashd_ok(&server, "signmessagewithprivkey", &sign_p));
    let verify_p =
        format!("[{},{},\"spv-rpc-check\"]", json_str(&recv_addr), json_str(sig.as_str().unwrap()));
    assert_eq!(
        call_ok(&node, "verifymessage", &verify_p),
        dashd_ok(&server, "verifymessage", &verify_p)
    );

    // 3. Pure rawtransaction commands: exact match with dashd.
    let block6_hash = server.block_hash(6);
    let block6_core = dashd_ok(&server, "getblock", &format!("[{},2]", json_str(&block6_hash)));
    let cb6_txid = block6_core["tx"][0]["txid"].as_str().unwrap().to_owned();
    let cb6_value = block6_core["tx"][0]["vout"][0]["value"].as_f64().unwrap();
    let normal_out = ((cb6_value - 0.001) * 1e8).round() / 1e8;
    let high_fee_out = ((cb6_value - 10.0).max(1.0) * 1e8).round() / 1e8;
    let create_p =
        format!(r#"[[{{"txid":"{cb6_txid}","vout":0}}],{{"{}":{normal_out}}}]"#, NODE_ADDRESSES[0]);
    let raw_tx = call_ok(&node, "createrawtransaction", &create_p);
    assert_eq!(raw_tx, dashd_ok(&server, "createrawtransaction", &create_p));
    let decode_p = format!("[{}]", json_str(raw_tx.as_str().unwrap()));
    assert_eq!(
        call_ok(&node, "decoderawtransaction", &decode_p),
        dashd_ok(&server, "decoderawtransaction", &decode_p)
    );
    assert_eq!(
        call_ok(&node, "decodescript", r#"["6a02beef"]"#),
        dashd_ok(&server, "decodescript", r#"["6a02beef"]"#)
    );

    // 4. Chain RPCs: getblockcount, getbestblockhash, getblockhash.
    assert_eq!(call_ok(&node, "getblockcount", "[]"), dashd_ok(&server, "getblockcount", "[]"));
    assert_eq!(
        call_ok(&node, "getbestblockhash", "[]"),
        dashd_ok(&server, "getbestblockhash", "[]")
    );
    for h in [0, 1, 6, tip_height] {
        let p = format!("[{h}]");
        assert_eq!(call_ok(&node, "getblockhash", &p), dashd_ok(&server, "getblockhash", &p));
    }
    for oob in [-1, tip_height + 1] {
        let p = format!("[{oob}]");
        assert_eq!(call_err(&node, "getblockhash", &p), dashd_err(&server, "getblockhash", &p));
    }

    // 5. getblockheader: hex and verbose field-by-field comparison. Fetched blocks (h = 6) match
    // Core's nTx; unfetched headers report nTx: 0, as Core does for headers without blocks.
    for h in [0, 6, tip_height] {
        let hash = server.block_hash(h);
        let p_hex = format!("[{},false]", json_str(&hash));
        assert_eq!(
            call_ok(&node, "getblockheader", &p_hex),
            dashd_ok(&server, "getblockheader", &p_hex)
        );
        let p_obj = format!("[{},true]", json_str(&hash));
        let spv_hdr = call_ok(&node, "getblockheader", &p_obj);
        let core_hdr = dashd_ok(&server, "getblockheader", &p_obj);
        assert_eq!(keys(&spv_hdr), keys(&core_hdr), "getblockheader keys at {h}");
        for k in keys(&core_hdr) {
            if k == "nTx" && h != 6 {
                assert_eq!(spv_hdr["nTx"], json!(0));
            } else {
                assert_eq!(spv_hdr[&k], core_hdr[&k], "getblockheader.{k} at {h}");
            }
        }
    }
    let unknown_hash = "0000000000000000000000000000000000000000000000000000000000000001";
    let unknown_p = format!("[{}]", json_str(unknown_hash));
    assert_eq!(
        call_err(&node, "getblockheader", &unknown_p),
        dashd_err(&server, "getblockheader", &unknown_p)
    );

    // 6. getblockchaininfo: field-by-field comparison.
    let spv_bci = call_ok(&node, "getblockchaininfo", "[]");
    let core_bci = dashd_ok(&server, "getblockchaininfo", "[]");
    assert_eq!(keys(&spv_bci), keys(&core_bci), "getblockchaininfo keys");
    for k in keys(&core_bci) {
        match k.as_str() {
            // Documented difference: size_on_disk is spv/ dir size.
            "size_on_disk" => assert!(spv_bci["size_on_disk"].as_u64().unwrap() > 0),
            // Documented difference: verificationprogress is computed from header time.
            "verificationprogress" => {
                let vp = spv_bci["verificationprogress"].as_f64().unwrap();
                assert!((0.0..=1.0).contains(&vp) && vp > 0.9, "vp={vp}");
            }
            _ => assert_eq!(spv_bci[&k], core_bci[&k], "getblockchaininfo.{k}"),
        }
    }

    // 7. getblock: stored wallet-matched block (verbosity 0, 1, 2), unmatched block (-1), unknown (-5).
    for v in [0, 1] {
        let p = format!("[{},{v}]", json_str(&block6_hash));
        assert_eq!(call_ok(&node, "getblock", &p), dashd_ok(&server, "getblock", &p), "v={v}");
    }
    let p_v2 = format!("[{},2]", json_str(&block6_hash));
    let spv_blk2 = call_ok(&node, "getblock", &p_v2);
    let mut core_blk2 = dashd_ok(&server, "getblock", &p_v2);
    for tx in spv_blk2["tx"].as_array().unwrap() {
        assert!(tx.get("instantlock").is_none(), "SPV omits getblock tx.instantlock");
        assert!(
            tx.get("instantlock_internal").is_none(),
            "SPV omits getblock tx.instantlock_internal"
        );
    }
    for tx in core_blk2["tx"].as_array_mut().unwrap() {
        let obj = tx.as_object_mut().unwrap();
        obj.remove("instantlock");
        obj.remove("instantlock_internal");
    }
    assert_eq!(spv_blk2, core_blk2, "v=2 without InstantSend lock fields");
    let unmatched_hash = server.block_hash(10);
    assert_eq!(
        call_err(&node, "getblock", &format!("[{}]", json_str(&unmatched_hash))),
        (-1, "Block not found on disk".to_owned())
    );
    assert_eq!(call_err(&node, "getblock", &unknown_p), dashd_err(&server, "getblock", &unknown_p));

    // 8. getbestchainlock: no ChainLock on regtest -> -1 matching dashd.
    assert_eq!(
        call_err(&node, "getbestchainlock", "[]"),
        dashd_err(&server, "getbestchainlock", "[]")
    );

    // 9. Network RPCs: getconnectioncount, getnetworkinfo, getpeerinfo + reconnect id bump.
    assert_eq!(
        call_ok(&node, "getconnectioncount", "[]"),
        dashd_ok(&server, "getconnectioncount", "[]")
    );
    let spv_ni = call_ok(&node, "getnetworkinfo", "[]");
    let core_ni = dashd_ok(&server, "getnetworkinfo", "[]");
    for k in [
        "version",
        "protocolversion",
        "localrelay",
        "networkactive",
        "connections",
        "connections_mn",
        "connections_mn_in",
        "connections_mn_out",
        "socketevents",
        "networks",
        "warnings",
    ] {
        assert_eq!(spv_ni[k], core_ni[k], "getnetworkinfo.{k}");
    }
    // Documented differences in getnetworkinfo:
    assert!(spv_ni["subversion"].as_str().unwrap().contains("/rdashd:"));
    assert_eq!(spv_ni["connections_in"], json!(0));
    assert_eq!(spv_ni["connections_out"], json!(1));
    assert!(
        spv_ni.get("timeoffset").is_none(),
        "SPV tracks no peer time offset -> omit timeoffset"
    );
    assert_eq!(spv_ni["localaddresses"], json!([]));
    assert!(spv_ni.get("relayfee").is_none(), "no mempool -> omit relayfee");
    assert!(spv_ni.get("incrementalfee").is_none(), "no mempool -> omit incrementalfee");
    let services: Vec<&str> = spv_ni["localservicesnames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(services.contains(&"HEADERS_COMPRESSED"), "{services:?}");

    let peers = call_ok(&node, "getpeerinfo", "[]");
    let peers_arr = peers.as_array().unwrap();
    assert_eq!(peers_arr.len(), 1);
    let peer0 = &peers_arr[0];
    let want_peer_keys: BTreeSet<String> =
        ["id", "addr", "inbound", "conntime"].map(str::to_owned).into();
    assert_eq!(keys(peer0), want_peer_keys, "getpeerinfo must have only the 4 fields");
    let expected_addr = format!("127.0.0.1:{}", server.p2p_port);
    assert_eq!(peer0["addr"], json!(expected_addr));
    assert_eq!(peer0["inbound"], json!(false));
    assert!(peer0["conntime"].as_i64().unwrap() > 0);
    let first_id = peer0["id"].as_i64().unwrap();

    // Disconnect and reconnect to the same address: id must increment.
    server.set_network_active(false);
    wait_until("spv peer disconnected", || call_ok(&node, "getconnectioncount", "[]") == json!(0));
    assert_eq!(call_ok(&node, "getpeerinfo", "[]"), json!([]));
    server.set_network_active(true);
    wait_until("spv peer reconnected", || call_ok(&node, "getconnectioncount", "[]") == json!(1));
    let peers_after = call_ok(&node, "getpeerinfo", "[]");
    assert_eq!(peers_after[0]["addr"], json!(expected_addr));
    assert!(peers_after[0]["id"].as_i64().unwrap() > first_id);

    // 10. mnsync: status matches Core's shape; other subcommands -> -8. The client is not synced
    // without a peer and is again soon after the reconnect above.
    wait_until("spv client synced again", || {
        call_ok(&node, "mnsync", r#"["status"]"#)["IsSynced"] == json!(true)
    });
    let spv_mn = call_ok(&node, "mnsync", r#"["status"]"#);
    let core_mn = dashd_ok(&server, "mnsync", r#"["status"]"#);
    assert_eq!(keys(&spv_mn), keys(&core_mn));
    assert_eq!(spv_mn["AssetID"], json!(999));
    assert_eq!(spv_mn["AssetName"], json!("MASTERNODE_SYNC_FINISHED"));
    assert_eq!(spv_mn["IsBlockchainSynced"], json!(true));
    assert_eq!(spv_mn["IsSynced"], json!(true));
    for sub in ["next", "reset", "other"] {
        assert_eq!(call_err(&node, "mnsync", &format!(r#"["{sub}"]"#)).0, -8);
    }

    // 11. sendrawtransaction: decode error, maxfeerate error, wallet-owned maxfeerate refusal, and
    // real broadcast accepted by dashd's mempool.
    assert_eq!(
        call_err(&node, "sendrawtransaction", r#"["00"]"#),
        dashd_err(&server, "sendrawtransaction", r#"["00"]"#)
    );
    assert_eq!(
        call_err(
            &node,
            "sendrawtransaction",
            &format!("[{},1.0]", json_str(raw_tx.as_str().unwrap()))
        ),
        dashd_err(
            &server,
            "sendrawtransaction",
            &format!("[{},1.0]", json_str(raw_tx.as_str().unwrap()))
        )
    );

    // High-fee tx spending wallet's matured coinbase (10 DASH fee -> well above default 0.10 DASH/kB).
    let high_fee_raw = call_ok(
        &node,
        "createrawtransaction",
        &format!(
            r#"[[{{"txid":"{cb6_txid}","vout":0}}],{{"{}":{high_fee_out}}}]"#,
            NODE_ADDRESSES[0]
        ),
    );
    let high_fee_signed = dashd_ok(
        &server,
        "signrawtransactionwithkey",
        &format!("[{},[{}]]", json_str(high_fee_raw.as_str().unwrap()), json_str(&wif)),
    );
    assert_eq!(high_fee_signed["complete"], json!(true));
    let high_fee_hex = high_fee_signed["hex"].as_str().unwrap();
    assert_eq!(
        call_err(&node, "sendrawtransaction", &format!("[{}]", json_str(high_fee_hex))),
        dashd_err(&server, "sendrawtransaction", &format!("[{}]", json_str(high_fee_hex)))
    );

    // Normal-fee tx (0.001 DASH fee): broadcast through SPV and verify dashd receives it.
    let signed = dashd_ok(
        &server,
        "signrawtransactionwithkey",
        &format!("[{},[{}]]", json_str(raw_tx.as_str().unwrap()), json_str(&wif)),
    );
    assert_eq!(signed["complete"], json!(true));
    let signed_hex = signed["hex"].as_str().unwrap();
    let sent_txid = call_ok(&node, "sendrawtransaction", &format!("[{}]", json_str(signed_hex)));
    let sent_txid_str = sent_txid.as_str().unwrap().to_owned();
    wait_until("dashd mempool has broadcast tx", || {
        dashd_ok(&server, "getrawmempool", "[]")
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t.as_str() == Some(&sent_txid_str))
    });

    // 12. getspvinfo has every §2.4 field.
    let spv_info = call_ok(&node, "getspvinfo", "[]");
    let want_spv_keys: BTreeSet<String> = [
        "headers",
        "filter_headers",
        "filters_committed",
        "masternodes",
        "chainlock_height",
        "wallet_synced_height",
        "synced",
        "mempool",
        "peers",
        "running",
    ]
    .map(str::to_owned)
    .into();
    assert_eq!(keys(&spv_info), want_spv_keys);
    assert_eq!(spv_info["headers"], json!(tip_height));
    assert_eq!(spv_info["filter_headers"], json!(tip_height));
    assert_eq!(spv_info["filters_committed"], json!(tip_height));
    assert_eq!(spv_info["wallet_synced_height"], json!(tip_height));
    assert_eq!(spv_info["synced"], json!(true));
    assert_eq!(spv_info["peers"], json!(1));
    assert_eq!(spv_info["running"], json!(true));
    assert!(spv_info["masternodes"].is_string());
    assert!(spv_info["mempool"].is_string());

    // 13. Unregistered methods answer -32601.
    for (method, params) in
        [("getblocktemplate", "[]"), ("getmempoolinfo", "[]"), ("masternode", r#"["list"]"#)]
    {
        assert_eq!(call_err(&node, method, params).0, -32601, "{method}");
    }

    // 14. Dashd-side reorg: RPCs show the new best tip and height, and old tip has confs -1.
    let old_tip = server.best_hash();
    reorg(&server, tip_height - 2);
    let new_tip_height = server.block_count();
    let new_tip_hash = server.best_hash();
    assert_eq!(new_tip_height, tip_height + 2);
    assert_ne!(new_tip_hash, old_tip);

    wait_until("spv followed reorg", || {
        call_ok(&node, "getblockcount", "[]") == json!(new_tip_height)
            && call_ok(&node, "getbestblockhash", "[]") == json!(new_tip_hash)
    });
    for h in (tip_height - 2)..=new_tip_height {
        let p = format!("[{h}]");
        assert_eq!(call_ok(&node, "getblockhash", &p), dashd_ok(&server, "getblockhash", &p));
    }
    let reorg_bci = call_ok(&node, "getblockchaininfo", "[]");
    assert_eq!(reorg_bci["blocks"], json!(new_tip_height));
    assert_eq!(reorg_bci["bestblockhash"], json!(new_tip_hash));
    let old_hdr = call_ok(&node, "getblockheader", &format!("[{}]", json_str(&old_tip)));
    assert_eq!(old_hdr["confirmations"], json!(-1), "{old_hdr}");

    node.stop();
    server.stop();
}

/// With zero peers, `getconnectioncount` is 0, `getpeerinfo` is empty, `getblockchaininfo`
/// starts at genesis with IBD true, and `sendrawtransaction` answers `-25`.
#[test]
fn idle_spv_node_reports_zero_peers_and_fails_broadcast_with_minus_25() {
    let (home, datadir) = home_and_datadir();
    let node = RpcNode::start(home.path(), &datadir, &["-spv", "-connect=0"]);

    assert_eq!(call_ok(&node, "getblockcount", "[]"), json!(0));
    assert_eq!(call_ok(&node, "getconnectioncount", "[]"), json!(0));
    assert_eq!(call_ok(&node, "getpeerinfo", "[]"), json!([]));
    let bci = call_ok(&node, "getblockchaininfo", "[]");
    assert_eq!(bci["blocks"], json!(0));
    assert_eq!(bci["initialblockdownload"], json!(true));
    let spv_info = call_ok(&node, "getspvinfo", "[]");
    assert_eq!(spv_info["peers"], json!(0));
    assert_eq!(spv_info["running"], json!(true));

    let raw = call_ok(
        &node,
        "createrawtransaction",
        r#"[[ {"txid":"0101010101010101010101010101010101010101010101010101010101010101","vout":0} ], {"data":"00"}]"#,
    );
    let (code, msg) =
        call_err(&node, "sendrawtransaction", &format!("[{}]", json_str(raw.as_str().unwrap())));
    assert_eq!(code, -25, "{msg}");
    assert!(!msg.is_empty());

    node.stop();
}
