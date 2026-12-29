use std::sync::Arc;

use super::*;
use crate::protocol::{RPC_MISC_ERROR, RPC_TYPE_ERROR};
use crate::testutil::FakeControl;

/// The fixture's `valid` rows: Core v24's operator-key log lines for this secret.
// dashd-masternode/tests/fixtures/am1-key/core-v24.json:259-279
const SECRET: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const BASIC: &str = "96a20bb9485ff6d8950955a629e8043a43775968ac133eb7b19c5f0389a2253676abdd6c86c7b68d38a1b7f6af8650e7";
const LEGACY: &str = "16a20bb9485ff6d8950955a629e8043a43775968ac133eb7b19c5f0389a2253676abdd6c86c7b68d38a1b7f6af8650e7";

fn bls_server(legacy_mn: bool, permissive_bool: bool) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register(&server, legacy_mn, permissive_bool);
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: "bls".into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn ok(server: &RpcServer, params: &str) -> String {
    call(server, params).unwrap().write()
}

fn error(server: &RpcServer, params: &str) -> (i32, String) {
    match call(server, params).unwrap_err() {
        RpcError::Json {
            code,
            message,
        } => (code, message),
        RpcError::Type(message) => (RPC_TYPE_ERROR, message),
        RpcError::Runtime(message) => (RPC_MISC_ERROR, message),
    }
}

fn entries(reply: &UniValue) -> &[(String, UniValue)] {
    match reply {
        UniValue::Obj(entries) => entries,
        other => panic!("{}", other.write()),
    }
}

fn reply(secret: &str, public: &str, scheme: &str) -> String {
    format!(r#"{{"secret":"{secret}","public":"{public}","scheme":"{scheme}"}}"#)
}

fn field(reply: &UniValue, key: &str) -> String {
    let (_, value) = entries(reply).iter().find(|(k, _)| k == key).unwrap();
    value.get_str().unwrap().to_owned()
}

const INVALID_SECRET: (i32, &str) = (-8, "secretKey must be a valid BLS secret key");

#[test]
fn fromsecret_prints_core_v24s_public_key_in_both_schemes() {
    let server = bls_server(false, false);
    for (params, public, scheme) in [
        (format!(r#"["fromsecret","{SECRET}"]"#), BASIC, "basic"),
        (format!(r#"["fromsecret","{SECRET}",null]"#), BASIC, "basic"),
        (format!(r#"["fromsecret","{SECRET}",false]"#), BASIC, "basic"),
        (format!(r#"["fromsecret","{SECRET}",true]"#), LEGACY, "legacy"),
        (format!(r#"["fromsecret","{}"]"#, SECRET.to_uppercase()), BASIC, "basic"),
    ] {
        assert_eq!(ok(&server, &params), reply(SECRET, public, scheme), "{params}");
    }
}

/// r-1, the largest secret below r, whose public key has its sign bit set, so the schemes' first
/// bytes differ: basic `b7`, legacy `97` (the fixture's `order-minus-one` rows, :237-257).
#[test]
fn fromsecret_of_the_order_minus_one_prints_its_sign_bit_in_both_schemes() {
    let server = bls_server(false, false);
    let mut below = GROUP_ORDER;
    below[31] -= 1;
    let secret = hex(&below);
    let tail = "f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
    for (legacy, public, scheme) in
        [("false", format!("b7{tail}"), "basic"), ("true", format!("97{tail}"), "legacy")]
    {
        let params = format!(r#"["fromsecret","{secret}",{legacy}]"#);
        assert_eq!(ok(&server, &params), reply(&secret, &public, scheme));
    }
}

/// r is a valid key whose public key is infinity in both schemes (the fixture's `group-order`
/// rows, :179-198).
#[test]
fn fromsecret_of_the_group_order_is_infinity() {
    let server = bls_server(false, false);
    let order = hex(&GROUP_ORDER);
    let infinity = format!("c0{}", "0".repeat(94));
    for (legacy, scheme) in [("false", "basic"), ("true", "legacy")] {
        let params = format!(r#"["fromsecret","{order}",{legacy}]"#);
        assert_eq!(ok(&server, &params), reply(&order, &infinity, scheme));
    }
}

#[test]
fn fromsecret_refuses_what_set_hex_str_refuses() {
    let server = bls_server(false, false);
    let mut above = GROUP_ORDER;
    above[31] += 1;
    for secret in [
        String::new(),
        "00".into(),
        SECRET[..63].into(),
        SECRET[2..].into(),
        format!("{SECRET}21"),
        format!("{}zz", &SECRET[..62]),
        format!(" {}", &SECRET[1..]),
        format!("0x{}", &SECRET[2..]),
        "0".repeat(64),
        hex(&above),
        "f".repeat(64),
    ] {
        let params = format!(r#"["fromsecret","{secret}"]"#);
        assert_eq!(
            error(&server, &params),
            (INVALID_SECRET.0, INVALID_SECRET.1.into()),
            "{secret}"
        );
    }
    assert_eq!(error(&server, r#"["fromsecret",1]"#).0, RPC_TYPE_ERROR);
    assert_eq!(error(&server, r#"["fromsecret",null]"#).0, RPC_TYPE_ERROR);
}

/// `legacy` is read first, strictly unless `-deprecatedrpc=permissive_bool`.
#[test]
fn fromsecret_reads_legacy_before_the_secret() {
    let strict = bls_server(false, false);
    let want = (
        -8,
        "bls_legacy_scheme must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing."
            .to_owned(),
    );
    for legacy in [r#""true""#, "1", r#""bad""#] {
        assert_eq!(error(&strict, &format!(r#"["fromsecret","zz",{legacy}]"#)), want, "{legacy}");
    }
    let permissive = bls_server(false, true);
    let legacy = ok(&permissive, &format!(r#"["fromsecret","{SECRET}","yes"]"#));
    assert_eq!(legacy, reply(SECRET, LEGACY, "legacy"));
    assert_eq!(
        error(&permissive, r#"["fromsecret","zz","bad"]"#),
        (-8, "bls_legacy_scheme must be true, false, yes, no, 1 or 0 (not 'bad')".to_owned())
    );
}

#[test]
fn generate_is_a_key_pair_fromsecret_reproduces() {
    let server = bls_server(false, false);
    for params in [r#"["generate"]"#, r#"["generate",null]"#] {
        let generated = call(&server, params).unwrap();
        let keys: Vec<_> = entries(&generated).iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["secret", "public", "scheme"]);
        let secret = field(&generated, "secret");
        assert_eq!(secret.len(), 64);
        assert!(secret.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(field(&generated, "public").len(), 96);
        assert_eq!(field(&generated, "scheme"), "basic");
        let again = ok(&server, &format!(r#"["fromsecret","{secret}"]"#));
        assert_eq!(again, generated.write());
    }
    let first = field(&call(&server, r#"["generate"]"#).unwrap(), "secret");
    assert_ne!(first, field(&call(&server, r#"["generate"]"#).unwrap(), "secret"));
}

#[test]
fn generate_takes_legacy_only_under_deprecatedrpc_legacy_mn() {
    let refused = (
        RPC_MISC_ERROR,
        "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to set this argument".to_owned(),
    );
    let server = bls_server(false, false);
    for legacy in ["true", "false", r#""bad""#] {
        assert_eq!(error(&server, &format!(r#"["generate",{legacy}]"#)), refused, "{legacy}");
    }
    let enabled = bls_server(true, false);
    for (legacy, scheme) in [("true", "legacy"), ("false", "basic")] {
        let generated = call(&enabled, &format!(r#"["generate",{legacy}]"#)).unwrap();
        assert_eq!(field(&generated, "scheme"), scheme);
        let secret = field(&generated, "secret");
        let again = ok(&enabled, &format!(r#"["fromsecret","{secret}",{legacy}]"#));
        assert_eq!(again, generated.write());
    }
    assert_eq!(error(&enabled, r#"["generate","bad"]"#).0, -8);
}

#[test]
fn bls_alone_or_with_an_unknown_command_is_refused() {
    let server = bls_server(false, false);
    let help = |name| dash_rpc_spec::command(name).unwrap().help.to_owned();
    assert_eq!(error(&server, "[]"), (RPC_MISC_ERROR, help("bls")));
    assert_eq!(error(&server, r#"["unknown"]"#), (-8, "Must be a valid command".to_owned()));
    assert_eq!(error(&server, r#"["fromsecret"]"#), (RPC_MISC_ERROR, help("bls fromsecret")));
    assert_eq!(error(&server, r#"["generate",true,1]"#), (RPC_MISC_ERROR, help("bls generate")));
}
