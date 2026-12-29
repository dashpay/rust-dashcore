use std::fs;
use std::path::Path;
use std::sync::Arc;

use dash_evo::proof::ProofState;

use super::*;
use crate::protocol::{RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR};
use crate::request::find_value;
use crate::testutil::FakeControl;

fn proof_server() -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_proof_commands(&server, Arc::default());
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, params: UniValue) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: "verifyquorumproofchain".into(),
        params,
        ..Default::default()
    })
}

fn rpc_err(err: RpcError) -> (i32, String) {
    match err {
        RpcError::Json {
            code,
            message,
        } => (code, message),
        RpcError::Type(message) => (RPC_TYPE_ERROR, message),
        RpcError::Runtime(message) => (RPC_MISC_ERROR, message),
    }
}

fn fixture_json() -> (UniValue, UniValue, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/core/0364ed626ec2/test/functional/data/quorum_proof.json");
    let raw = fs::read(&path).expect("read quorum_proof.json");
    let UniValue::Obj(fields) = UniValue::read(&raw).expect("parse quorum_proof.json") else {
        panic!("expected fixture object");
    };
    let checkpoint = find_value(&fields, "checkpoint").clone();
    let target = find_value(&fields, "target").clone();
    let proof_hex = find_value(&fields, "proof_hex").get_str().expect("proof_hex").to_owned();
    (checkpoint, target, proof_hex)
}

fn obj_with_replaced(base: &UniValue, key: &str, replacement: UniValue) -> UniValue {
    let UniValue::Obj(entries) = base else {
        panic!("expected object");
    };
    UniValue::Obj(
        entries
            .iter()
            .map(|(k, v)| {
                if k == key {
                    (k.clone(), replacement.clone())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect(),
    )
}

fn obj_without(base: &UniValue, missing: &str) -> UniValue {
    let UniValue::Obj(entries) = base else {
        panic!("expected object");
    };
    UniValue::Obj(entries.iter().filter(|(k, _)| k != missing).cloned().collect())
}

#[test]
fn to_json_of_known_state() {
    let mut block_hash = [0u8; 32];
    block_hash[0] = 0x01;
    block_hash[31] = 0xab;
    let mut masternode_root = [0u8; 32];
    masternode_root[0] = 0x23;
    let mut quorum_root = [0u8; 32];
    quorum_root[31] = 0xfe;

    let state = ProofState {
        network: 1,
        height: 1_548_500,
        block_hash,
        masternode_root,
        quorum_root,
    };
    let json = to_json(&state);
    let expected = format!(
        r#"{{"network":1,"height":1548500,"block_hash":"ab{}01","masternode_root":"{}23","quorum_root":"fe{}"}}"#,
        "00".repeat(30),
        "00".repeat(31),
        "00".repeat(31),
    );
    assert_eq!(json.write(), expected);
}

#[test]
fn from_json_accepts_valid_and_uppercase_and_first_duplicate() {
    let (checkpoint, _, _) = fixture_json();
    let parsed = from_json(&checkpoint).expect("valid checkpoint");
    assert_eq!(to_json(&parsed).write(), checkpoint.write());

    // Uppercase hex is accepted and round-trips to lowercase.
    let UniValue::Obj(entries) = &checkpoint else {
        panic!("object");
    };
    let upper = UniValue::Obj(
        entries
            .iter()
            .map(|(k, v)| match v {
                UniValue::Str(s) => (k.clone(), UniValue::Str(s.to_ascii_uppercase())),
                other => (k.clone(), other.clone()),
            })
            .collect(),
    );
    assert_eq!(from_json(&upper).expect("uppercase hex"), parsed);

    // Duplicate key takes the first entry (Core's UniValue::operator[]).
    let mut dup_entries = entries.clone();
    dup_entries.push(("network".into(), 99i64.into()));
    assert_eq!(
        from_json(&UniValue::Obj(dup_entries)).expect("duplicate key").network,
        parsed.network
    );
}

#[test]
fn from_json_rejects_non_object_and_missing_fields() {
    let (checkpoint, _, _) = fixture_json();
    for non_obj in [
        UniValue::Null,
        UniValue::new_array(),
        UniValue::Bool(true),
        UniValue::Num("0".into()),
        UniValue::Str("{}".into()),
    ] {
        assert_eq!(from_json(&non_obj).unwrap_err(), "snapshot fields missing");
    }

    for key in ["network", "height", "block_hash", "masternode_root", "quorum_root"] {
        assert_eq!(
            from_json(&obj_without(&checkpoint, key)).unwrap_err(),
            "snapshot fields missing",
            "missing {key}"
        );
    }
}

#[test]
fn from_json_rejects_bad_numbers() {
    let (checkpoint, _, _) = fixture_json();

    // Null network exists as a key, so it reaches getInt<uint8_t> type check.
    assert_eq!(
        from_json(&obj_with_replaced(&checkpoint, "network", UniValue::Null)).unwrap_err(),
        "JSON value of type null is not of expected type number"
    );
    for bad_net in ["256", "-1"] {
        assert_eq!(
            from_json(&obj_with_replaced(&checkpoint, "network", UniValue::Num(bad_net.into())))
                .unwrap_err(),
            "JSON integer out of range",
            "network {bad_net}"
        );
    }
    assert_eq!(
        from_json(&obj_with_replaced(&checkpoint, "height", UniValue::Num("4294967296".into())))
            .unwrap_err(),
        "JSON integer out of range"
    );
}

#[test]
fn from_json_rejects_bad_hashes() {
    let (checkpoint, _, _) = fixture_json();

    for key in ["block_hash", "masternode_root", "quorum_root"] {
        assert_eq!(
            from_json(&obj_with_replaced(&checkpoint, key, UniValue::Num("0".into()))).unwrap_err(),
            "JSON value of type number is not of expected type string",
            "non-string {key}"
        );
    }

    let h63 = "a".repeat(63);
    let h65 = "a".repeat(65);
    let non_hex = format!("{}zz", "a".repeat(62));
    for (label, bad) in [("63-char", h63), ("65-char", h65), ("non-hex", non_hex)] {
        assert_eq!(
            from_json(&obj_with_replaced(&checkpoint, "block_hash", bad.into())).unwrap_err(),
            "snapshot hash encoding",
            "{label}"
        );
    }
}

#[test]
fn handler_phase_one_parse_errors_and_proof_hex_encoding() {
    let server = proof_server();
    let (checkpoint, _, proof_hex) = fixture_json();

    // Missing snapshot field -> -8 with exact text.
    let err = call(
        &server,
        UniValue::Arr(vec![obj_without(&checkpoint, "quorum_root"), proof_hex.clone().into()]),
    )
    .unwrap_err();
    assert_eq!(rpc_err(err), (RPC_INVALID_PARAMETER, "snapshot fields missing".into()));

    // Null network -> -8 with type error text.
    let err = call(
        &server,
        UniValue::Arr(vec![
            obj_with_replaced(&checkpoint, "network", UniValue::Null),
            proof_hex.clone().into(),
        ]),
    )
    .unwrap_err();
    assert_eq!(
        rpc_err(err),
        (RPC_INVALID_PARAMETER, "JSON value of type null is not of expected type number".into())
    );

    // Out-of-range minimum_height -> -8 with range text.
    for bad_min in ["-1", "4294967296"] {
        let err = call(
            &server,
            UniValue::Arr(vec![
                checkpoint.clone(),
                proof_hex.clone().into(),
                UniValue::Num(bad_min.into()),
            ]),
        )
        .unwrap_err();
        assert_eq!(
            rpc_err(err),
            (RPC_INVALID_PARAMETER, "JSON integer out of range".into()),
            "minimum_height {bad_min}"
        );
    }

    // Proof hex size/encoding -> -8 for 2097154 chars, odd length, non-hex, and "".
    for (label, bad_hex) in [
        ("too-long", "00".repeat(1_048_577)),
        ("odd", "abc".into()),
        ("non-hex", "zz".into()),
        ("empty", String::new()),
    ] {
        let err =
            call(&server, UniValue::Arr(vec![checkpoint.clone(), bad_hex.into()])).unwrap_err();
        assert_eq!(
            rpc_err(err),
            (RPC_INVALID_PARAMETER, "Proof hex size/encoding".into()),
            "{label}"
        );
    }
}

#[test]
fn handler_phase_two_valid_decode_verify_and_stale() {
    let server = proof_server();
    let (checkpoint, target, proof_hex) = fixture_json();

    // Recorded proof succeeds with valid: true and exact fixture target.
    let reply = call(&server, UniValue::Arr(vec![checkpoint.clone(), proof_hex.clone().into()]))
        .expect("recorded proof succeeds");
    assert_eq!(reply.write(), format!(r#"{{"valid":true,"target":{}}}"#, target.write()));

    // Explicit null minimum_height behaves as 0.
    let reply_null_min = call(
        &server,
        UniValue::Arr(vec![checkpoint.clone(), proof_hex.clone().into(), UniValue::Null]),
    )
    .expect("null minimum_height succeeds");
    assert_eq!(reply_null_min.write(), reply.write());

    // Decode failure returns {"valid": false, "error": ...}, not an RPC error.
    let old_magic = format!("444153484e433031{}", &proof_hex[16..]);
    let decode_fail = call(&server, UniValue::Arr(vec![checkpoint.clone(), old_magic.into()]))
        .expect("no rpc err");
    assert_eq!(decode_fail.write(), r#"{"valid":false,"error":"proof version"}"#);

    // The largest proof text is decoded, not refused with -8.
    let largest =
        call(&server, UniValue::Arr(vec![checkpoint.clone(), "00".repeat(1_048_576).into()]))
            .expect("no rpc err");
    assert_eq!(largest.write(), r#"{"valid":false,"error":"proof version"}"#);

    // Verify failure returns {"valid": false, "error": ...}, not an RPC error.
    let wrong_root = obj_with_replaced(&checkpoint, "quorum_root", "01".repeat(32).into());
    let verify_fail = call(&server, UniValue::Arr(vec![wrong_root, proof_hex.clone().into()]))
        .expect("no rpc err");
    assert_eq!(verify_fail.write(), r#"{"valid":false,"error":"untrusted snapshot"}"#);

    // Stale proof target returns {"valid": false, "error": "Stale proof target"}.
    let UniValue::Obj(target_fields) = &target else {
        panic!("target object");
    };
    let target_height = find_value(target_fields, "height").get_int64().expect("target height");
    let stale = call(
        &server,
        UniValue::Arr(vec![checkpoint, proof_hex.into(), (target_height + 1).into()]),
    )
    .expect("no rpc err");
    assert_eq!(stale.write(), r#"{"valid":false,"error":"Stale proof target"}"#);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedRequest {
    checkpoint_hash: BlockHash,
    minimum: i32,
    quorum: Option<(QuorumHash, u8)>,
    node_count: u8,
}

struct MockProofNode {
    ctx_err: Option<ProofRpcError>,
    reply: Result<ProofReply, ProofRpcError>,
    seen: std::sync::Mutex<Option<RecordedRequest>>,
}

impl MockProofNode {
    fn ok(proof_bytes: Vec<u8>, target: ProofState) -> Arc<Self> {
        Self::ok_with_bootstrap(proof_bytes, Vec::new(), target)
    }

    fn ok_with_bootstrap(
        proof_bytes: Vec<u8>,
        bootstrap: Vec<u8>,
        target: ProofState,
    ) -> Arc<Self> {
        Arc::new(Self {
            ctx_err: None,
            reply: Ok(ProofReply {
                proof_bytes,
                bootstrap,
                target,
            }),
            seen: std::sync::Mutex::new(None),
        })
    }

    fn err(ctx_err: Option<ProofRpcError>, reply: ProofRpcError) -> Arc<Self> {
        Arc::new(Self {
            ctx_err,
            reply: Err(reply),
            seen: std::sync::Mutex::new(None),
        })
    }
}

impl NodeProof for MockProofNode {
    fn ensure_contexts(&self) -> Result<(), ProofRpcError> {
        match &self.ctx_err {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    fn quorum_proof_chain(&self, req: ProofRequest) -> Result<ProofReply, ProofRpcError> {
        *self.seen.lock().expect("lock") = Some(RecordedRequest {
            checkpoint_hash: req.checkpoint_hash,
            minimum: req.minimum,
            quorum: req.quorum,
            node_count: req.node_count,
        });
        match &self.reply {
            Ok(r) => Ok(ProofReply {
                proof_bytes: r.proof_bytes.clone(),
                bootstrap: r.bootstrap.clone(),
                target: r.target,
            }),
            Err(e) => Err(e.clone()),
        }
    }
}

fn build_server(node: Arc<dyn NodeProof>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_proof_build_commands(&server, node);
    server.start();
    server.set_warmup_finished();
    server
}

fn call_get(server: &RpcServer, params: UniValue) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: "getquorumproofchain".into(),
        params,
        ..Default::default()
    })
}

fn sample_state() -> ProofState {
    let mut block_hash = [0u8; 32];
    block_hash[0] = 0x01;
    let mut masternode_root = [0u8; 32];
    masternode_root[0] = 0x02;
    let mut quorum_root = [0u8; 32];
    quorum_root[0] = 0x03;
    ProofState {
        network: 1,
        height: 905_200,
        block_hash,
        masternode_root,
        quorum_root,
    }
}

#[test]
fn get_quorum_proof_chain_contexts_before_params() {
    let no_llmq = build_server(MockProofNode::err(
        Some(ProofRpcError::NoLlmq),
        ProofRpcError::CheckpointNotActive,
    ));
    let err = call_get(&no_llmq, UniValue::Arr(vec!["bad".into()])).unwrap_err();
    assert_eq!(rpc_err(err), (RPC_INTERNAL_ERROR, "Node LLMQ context not found".into()));

    let no_chainman = build_server(MockProofNode::err(
        Some(ProofRpcError::NoChainman),
        ProofRpcError::CheckpointNotActive,
    ));
    let err = call_get(&no_chainman, UniValue::Arr(vec!["bad".into()])).unwrap_err();
    assert_eq!(rpc_err(err), (RPC_INTERNAL_ERROR, "Node chainman not found".into()));
}

#[test]
fn get_quorum_proof_chain_argument_matrix_and_null_defaults() {
    let node = MockProofNode::ok(vec![0xde, 0xad, 0xbe, 0xef], sample_state());
    let server = build_server(node.clone());
    let valid_hash = "ab".repeat(32);

    // Bad checkpoint_hash parse_hash_v texts.
    let err = call_get(&server, UniValue::Arr(vec!["ab".into()])).unwrap_err();
    assert_eq!(
        rpc_err(err),
        (RPC_INVALID_PARAMETER, "checkpoint_hash must be of length 64 (not 2, for 'ab')".into())
    );
    let non_hex_cp = format!("{}zz", "ab".repeat(31));
    let err = call_get(&server, UniValue::Arr(vec![non_hex_cp.clone().into()])).unwrap_err();
    assert_eq!(
        rpc_err(err),
        (
            RPC_INVALID_PARAMETER,
            format!("checkpoint_hash must be hexadecimal string (not '{non_hex_cp}')")
        )
    );

    // Every clause of "Invalid proof request".
    let invalid_cases: Vec<(&str, UniValue)> = vec![
        ("minimum < 0", UniValue::Arr(vec![valid_hash.clone().into(), (-1i64).into()])),
        (
            "type < 0",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                valid_hash.clone().into(),
                (-1i64).into(),
            ]),
        ),
        (
            "type > 255",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                valid_hash.clone().into(),
                256i64.into(),
            ]),
        ),
        (
            "node_count < 0",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                "".into(),
                0i64.into(),
                (-1i64).into(),
            ]),
        ),
        (
            "node_count > 15",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                "".into(),
                0i64.into(),
                16i64.into(),
            ]),
        ),
        (
            "empty quorum_hash with nonzero type",
            UniValue::Arr(vec![valid_hash.clone().into(), 0i64.into(), "".into(), 106i64.into()]),
        ),
        (
            "nonempty quorum_hash with zero type",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                valid_hash.clone().into(),
                0i64.into(),
            ]),
        ),
        (
            "short quorum_hash",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                "a".repeat(63).into(),
                106i64.into(),
            ]),
        ),
        (
            "long quorum_hash",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                "a".repeat(65).into(),
                106i64.into(),
            ]),
        ),
        (
            "non-hex quorum_hash",
            UniValue::Arr(vec![
                valid_hash.clone().into(),
                0i64.into(),
                format!("{}zz", "a".repeat(62)).into(),
                106i64.into(),
            ]),
        ),
    ];
    for (label, params) in invalid_cases {
        let err = call_get(&server, params).unwrap_err();
        assert_eq!(
            rpc_err(err),
            (RPC_INVALID_PARAMETER, "Invalid proof request".into()),
            "{label}"
        );
    }

    // Explicit nulls default to (0, "", 0, 0).
    let reply = call_get(
        &server,
        UniValue::Arr(vec![
            valid_hash.clone().into(),
            UniValue::Null,
            UniValue::Null,
            UniValue::Null,
            UniValue::Null,
        ]),
    )
    .expect("null defaults succeed");
    let seen = node.seen.lock().expect("lock").clone().expect("recorded");
    assert_eq!(seen.checkpoint_hash, valid_hash.parse::<BlockHash>().expect("hash"));
    assert_eq!(seen.minimum, 0);
    assert_eq!(seen.quorum, None);
    assert_eq!(seen.node_count, 0);

    // Exact result key order: proof_hex, bootstrap_hex, target.
    let expected = format!(
        r#"{{"proof_hex":"deadbeef","bootstrap_hex":"","target":{}}}"#,
        to_json(&sample_state()).write()
    );
    assert_eq!(reply.write(), expected);

    // Record request passing argument rules forwards parsed quorum and node_count.
    let rec_reply = call_get(
        &server,
        UniValue::Arr(vec![
            valid_hash.clone().into(),
            10i64.into(),
            valid_hash.clone().into(),
            106i64.into(),
            4i64.into(),
        ]),
    )
    .expect("record request succeeds");
    assert_eq!(rec_reply.write(), expected);
    let seen = node.seen.lock().expect("lock").clone().expect("recorded");
    assert_eq!(seen.minimum, 10);
    assert_eq!(seen.quorum, Some((QuorumHash::from(uint256_s(&valid_hash)), 106)));
    assert_eq!(seen.node_count, 4);
}

#[test]
fn get_quorum_proof_chain_accepts_upper_bounds_and_uppercase_hex() {
    let node = MockProofNode::ok(vec![0xde, 0xad, 0xbe, 0xef], sample_state());
    let server = build_server(node.clone());
    let valid_hash = "ab".repeat(32);
    let upper_hash = "AB".repeat(32);
    let reply = call_get(
        &server,
        UniValue::Arr(vec![
            valid_hash.into(),
            0i64.into(),
            upper_hash.clone().into(),
            255i64.into(),
            15i64.into(),
        ]),
    )
    .expect("upper-bound record request succeeds");
    let expected = format!(
        r#"{{"proof_hex":"deadbeef","bootstrap_hex":"","target":{}}}"#,
        to_json(&sample_state()).write()
    );
    assert_eq!(reply.write(), expected);
    let seen = node.seen.lock().expect("lock").clone().expect("recorded");
    assert_eq!(seen.quorum, Some((QuorumHash::from(uint256_s(&upper_hash)), 255)));
    assert_eq!(seen.node_count, 15);
}

#[test]
fn get_quorum_proof_chain_rejects_too_many_arguments() {
    let server = build_server(MockProofNode::ok(vec![], sample_state()));
    let valid_hash = "ab".repeat(32);
    let help = dash_rpc_spec::command("getquorumproofchain").expect("v24 spec").help;
    let err = call_get(
        &server,
        UniValue::Arr(vec![
            valid_hash.into(),
            0i64.into(),
            "".into(),
            0i64.into(),
            0i64.into(),
            0i64.into(),
        ]),
    )
    .unwrap_err();
    assert_eq!(rpc_err(err), (RPC_MISC_ERROR, help.to_owned()));
}

#[test]
fn get_quorum_proof_chain_quorum_byte_order_and_bootstrap_hex() {
    let cp_text: String = (0x10u8..0x30).map(|b| format!("{b:02x}")).collect();
    let quorum_text: String = (0x01u8..=0x20).map(|b| format!("{b:02x}")).collect();
    assert_eq!(quorum_text.len(), 64);

    let via_parse_hash_v: BlockHash =
        parse_hash_v(&UniValue::Str(quorum_text.clone()), "quorum_hash").expect("parse_hash_v");
    assert_eq!(uint256_s(&quorum_text), *via_parse_hash_v.as_bytes());

    let node = MockProofNode::ok_with_bootstrap(
        vec![0xde, 0xad, 0xbe, 0xef],
        vec![0x01, 0x23, 0xab, 0xcd],
        sample_state(),
    );
    let server = build_server(node.clone());
    let reply = call_get(
        &server,
        UniValue::Arr(vec![
            cp_text.clone().into(),
            0i64.into(),
            quorum_text.into(),
            106i64.into(),
            3i64.into(),
        ]),
    )
    .expect("bootstrap reply");
    let seen = node.seen.lock().expect("lock").clone().expect("recorded");
    assert_eq!(seen.quorum, Some((QuorumHash::from(*via_parse_hash_v.as_bytes()), 106)));
    assert_eq!(seen.node_count, 3);
    let expected = format!(
        r#"{{"proof_hex":"deadbeef","bootstrap_hex":"0123abcd","target":{}}}"#,
        to_json(&sample_state()).write()
    );
    assert_eq!(reply.write(), expected);

    // Empty bootstrap bytes produce bootstrap_hex "".
    let empty_node =
        MockProofNode::ok_with_bootstrap(vec![0xde, 0xad, 0xbe, 0xef], Vec::new(), sample_state());
    let empty_server = build_server(empty_node.clone());
    let empty_reply = call_get(&empty_server, UniValue::Arr(vec![cp_text.into()]))
        .expect("empty bootstrap reply");
    let expected_empty = format!(
        r#"{{"proof_hex":"deadbeef","bootstrap_hex":"","target":{}}}"#,
        to_json(&sample_state()).write()
    );
    assert_eq!(empty_reply.write(), expected_empty);
    assert_eq!(empty_node.seen.lock().expect("lock").clone().expect("recorded").quorum, None);
}

#[test]
fn get_quorum_proof_chain_error_mapping() {
    let valid_hash = "ab".repeat(32);

    let not_active = build_server(MockProofNode::err(None, ProofRpcError::CheckpointNotActive));
    let err = call_get(&not_active, UniValue::Arr(vec![valid_hash.clone().into()])).unwrap_err();
    assert_eq!(
        rpc_err(err),
        (RPC_INVALID_PARAMETER, "Checkpoint is not on the active chain".into())
    );

    let runtime = build_server(MockProofNode::err(
        None,
        ProofRpcError::Runtime("No archived certificate within search budget".into()),
    ));
    let err = call_get(&runtime, UniValue::Arr(vec![valid_hash.into()])).unwrap_err();
    assert_eq!(
        rpc_err(err),
        (RPC_MISC_ERROR, "No archived certificate within search budget".into())
    );
}
