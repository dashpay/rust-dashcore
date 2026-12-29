//! T6 Q-4b-0: the 136 `qfcommit` cases of base-sdk's Core overlay corpus
//! (`tests/data/core_overlay-qfcommit-136.json5`, provenance in `tests/data/PROVENANCE.md`) through
//! the node's `qfcommit` read. Core refuses 72 of them, and the read refuses each; for the 64 Core
//! reads, the side-car's re-encode is Core's write-back.

use dash_consensus::primitives::P2pCommitment;
use dash_p2p::read::{self, HandlerRead, Msg, PeerCtx};
use dash_p2p_core::{CommandString, P2pMsg, ProtocolVersion};
use dash_pkc::bls::{BlsCtx, BlsEagerPk, BlsScIetf, BlsSchemeKind, BlsSchemeSource, BlsSecretKey};
use serde_json::Value;

const CORPUS: &str = include_str!("data/core_overlay-qfcommit-136.json5");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// A case's payload: hex, or a list of hex and `{"b": byte, "n": count}` runs.
fn raw(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => hex(s),
        Value::Array(parts) => parts
            .iter()
            .flat_map(|p| match p {
                Value::String(s) => hex(s),
                run => {
                    let byte =
                        u8::try_from(run["b"].as_u64().expect("a run byte")).expect("a byte");
                    vec![byte; usize::try_from(run["n"].as_u64().expect("a run count")).expect("n")]
                }
            })
            .collect(),
        other => panic!("a payload: {other}"),
    }
}

/// The corpus's cases: its header is `//` lines, its body JSON.
fn cases() -> Vec<Value> {
    let body: String =
        CORPUS.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    let corpus: Value = serde_json::from_str(&body).expect("the corpus");
    corpus["cases"].as_array().expect("cases").clone()
}

#[test]
fn the_qfcommit_read_matches_cores_overlay_cases() {
    let cases = cases();
    let (mut refused, mut reencoded) = (0, 0);
    let mut wrong = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().expect("a name");
        assert_eq!(case["command"], "qfcommit", "{name}");
        let version = i32::try_from(case["version"].as_i64().expect("a version")).expect("i32");
        let legacy = case["legacy"].as_bool().expect("legacy");
        let ctx = PeerCtx::new(ProtocolVersion::new(version), BlsCtx::from_legacy(legacy));
        let read = read::decode(&CommandString::QFCOMMIT, &raw(&case["raw"]), &ctx);
        let core = &case["core"];
        if core["ok"] == false {
            refused += 1;
            if let Ok(d) = read {
                wrong.push(format!("{name}: Core refuses ({}), read {:?}", core["class"], d.msg));
            }
            continue;
        }
        reencoded += 1;
        let qc = match read {
            Ok(read::Decoded {
                msg: Msg::Known(P2pMsg::QfCommit(qc)),
                ..
            }) => *qc,
            other => {
                wrong.push(format!("{name}: Core reads it, read {other:?}"));
                continue;
            }
        };
        let mut written = Vec::new();
        P2pCommitment::new(qc).expect("Core reads it").write_core(&mut written);
        let reenc = hex(core["reenc"].as_str().expect("reenc"));
        if written != reenc {
            wrong.push(format!("{name}: write_core differs from Core's write-back"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong cases:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!((cases.len(), refused, reencoded), (136, 72, 64));
}

/// Whether the handler read of `bytes` and [`P2pCommitment::decode`] agree: both refuse, or both
/// read the same commitment with the same side-car objects. `Some` holds the read.
fn handler_read_is_decode(bytes: &[u8], ctx: &PeerCtx) -> Option<P2pCommitment> {
    let handler = <P2pCommitment as HandlerRead>::read(&mut &bytes[..], ctx);
    match (handler, P2pCommitment::decode(&mut &bytes[..])) {
        (Ok(read), Ok(decoded)) => {
            assert_eq!(read, decoded);
            let (a, b) = (read.bls(), decoded.bls());
            assert_eq!(
                (a.quorum_public_key, a.quorum_sig, a.members_sig),
                (b.quorum_public_key, b.quorum_sig, b.members_sig)
            );
            Some(read)
        }
        (Err(_), Err(_)) => None,
        (read, decoded) => panic!("the reads disagree: {read:?} {decoded:?}"),
    }
}

/// The `qfcommit` handler read is [`P2pCommitment::decode`], the read the chainstate's rows build
/// their commitments with: the same refusals and side-cars on every overlay case, and on a key
/// whose bytes are canonical only in the other scheme, which reads as the invalid object.
#[test]
fn the_qfcommit_handler_read_is_the_side_car_decode() {
    let mut read = 0;
    for case in &cases() {
        let version = i32::try_from(case["version"].as_i64().expect("a version")).expect("i32");
        let legacy = case["legacy"].as_bool().expect("legacy");
        let ctx = PeerCtx::new(ProtocolVersion::new(version), BlsCtx::from_legacy(legacy));
        read += usize::from(handler_read_is_decode(&raw(&case["raw"]), &ctx).is_some());
    }
    assert_eq!(read, 64);

    let basic = BlsSchemeSource::Version(BlsSchemeKind::Basic);
    let key = (1u8..=u8::MAX)
        .map(|seed| BlsSecretKey::<BlsScIetf>::from_ikm(&[seed; 32]).expect("a key").public_key())
        .map(|pk| BlsEagerPk::decode(&pk.to_bytes(), basic).expect("a basic key"))
        .map(|pk| pk.to_bytes(BlsSchemeKind::Legacy))
        .find(|bytes| BlsEagerPk::decode(bytes, basic).is_ok_and(|pk| !pk.is_valid()))
        .expect("a key canonical only in the legacy scheme");
    let mut bytes = 3u16.to_le_bytes().to_vec();
    bytes.push(100);
    bytes.extend([1; 32]);
    bytes.extend([0, 0]);
    bytes.extend(key);
    bytes.extend([0; 32 + 96 + 96]);
    let ctx = PeerCtx::new(ProtocolVersion::new(70235), BlsCtx::BASIC);
    let qc = handler_read_is_decode(&bytes, &ctx).expect("the commitment reads");
    assert_eq!(*qc.quorum_public_key().as_bytes(), key);
    assert!(!qc.bls().quorum_public_key.is_valid());
}
