use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use dash_governance::GovParams;
use dash_params::{ChainParamsBuilder, Network, Release};

use super::{TimeOffset, register_governance_check_commands};
use crate::UniValue;
use crate::protocol::{RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

/// `FakeControl::now()`.
const NOW: i64 = 1_000_100;
const ADDRESS: &str = "yiF8EwYp3arP3Dpnr4pNnZyUuH4p4Rb66B";

struct Offset(AtomicI64);

impl TimeOffset for Offset {
    fn time_offset(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn params() -> GovParams {
    let chain = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    GovParams::from_chain_params(&chain).unwrap()
}

fn server(params: Option<GovParams>) -> (Arc<RpcServer>, Arc<Offset>) {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    let offset = Arc::new(Offset(AtomicI64::new(0)));
    register_governance_check_commands(&server, Arc::clone(&offset) as _, params);
    server.start();
    server.set_warmup_finished();
    (server, offset)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn call(server: &RpcServer, sub: &str, arg: &str) -> Result<UniValue, RpcError> {
    let params = format!(r#"["{sub}","{arg}"]"#);
    server.execute(&JsonRpcRequest {
        method: "gobject".into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn error(result: Result<UniValue, RpcError>) -> (i32, String) {
    let err = result.unwrap_err();
    let message = match &err {
        RpcError::Json {
            message,
            ..
        }
        | RpcError::Type(message)
        | RpcError::Runtime(message) => message.clone(),
    };
    (err.code(), message)
}

/// Fields to set (`Some`) or remove (`None`).
type Edit<'a> = &'a [(&'a str, Option<&'a str>)];

/// A proposal on regtest, valid until `NOW + 100`, with `edit` applied to its fields.
fn proposal(edit: Edit) -> String {
    let mut fields = vec![
        ("type", "1".to_owned()),
        ("name", r#""Proposal_1""#.to_owned()),
        ("start_epoch", (NOW - 100).to_string()),
        ("end_epoch", (NOW + 100).to_string()),
        ("payment_amount", "3.3".to_owned()),
        ("payment_address", format!(r#""{ADDRESS}""#)),
        ("url", r#""https://dash.org""#.to_owned()),
    ];
    for (key, value) in edit {
        match (fields.iter().position(|(k, _)| k == key), value) {
            (Some(i), Some(v)) => fields[i].1 = (*v).to_owned(),
            (Some(i), None) => {
                fields.remove(i);
            }
            (None, Some(v)) => fields.push((key, (*v).to_owned())),
            (None, None) => {}
        }
    }
    let body: Vec<String> = fields.iter().map(|(k, v)| format!(r#""{k}":{v}"#)).collect();
    format!("{{{}}}", body.join(","))
}

fn check(server: &RpcServer, data: &str) -> Result<UniValue, RpcError> {
    call(server, "check", &hex(data.as_bytes()))
}

fn invalid(server: &RpcServer, data: &str) -> String {
    let (code, message) = error(check(server, data));
    assert_eq!(code, RPC_INVALID_PARAMETER, "{data}");
    message.strip_prefix("Invalid proposal data, error messages: ").unwrap_or(&message).to_owned()
}

const NOT_PROPOSAL: &str = "Invalid object type, only proposals can be validated";

/// `deserialize` writes what the reader built; a key without a value is -1 with libstdc++'s
/// `vector::at` text; bad hex is empty data, written as null.
// Core: rpc/governance.cpp v24.0.2:72-95; univalue/lib/univalue_write.cpp v24.0.2:91-113
#[test]
fn deserialize_answers_cores_text_and_errors() {
    let (server, _) = server(None);
    let text = |arg: &str| call(&server, "deserialize", arg).unwrap().write();
    let of = |data: &[u8]| text(&hex(data));
    assert_eq!(
        of(br#"{"a":[1,{"b":"\u0001\n"}],"c":{}}"#),
        r#""{\"a\":[1,{\"b\":\"\\u0001\\n\"}],\"c\":{}}""#
    );
    assert_eq!(of(br#"{"a":[1,2"#), r#""{\"a\":[1,2]}""#);
    assert_eq!(of(br#"[["proposal",{"type":1}]]"#), r#""[[\"proposal\",{\"type\":1}]]""#);
    assert_eq!(text(""), r#""null""#);
    assert_eq!(text("7b7d0"), r#""null""#);
    assert_eq!(text("7b7g"), r#""null""#);
    assert_eq!(text("7 b7d"), r#""null""#);
    assert_eq!(text("7b 7d"), r#""{}""#);
    for (data, n) in [(&br#"{"a":"#[..], 0), (br#"{"a":1,"b":"#, 1)] {
        assert_eq!(
            error(call(&server, "deserialize", &hex(data))),
            (
                RPC_MISC_ERROR,
                format!(
                    "vector::_M_range_check: __n (which is {n}) >= this->size() (which is {n})"
                )
            )
        );
    }
    // DEC-2381 Q7: a code point above U+10FFFF is written back raw by Core, lossily here.
    assert_eq!(
        of(b"{\"a\":\"\xf4\x90\x80\x80\"}"),
        "\"{\\\"a\\\":\\\"\u{fffd}\u{fffd}\u{fffd}\u{fffd}\\\"}\""
    );
    assert_eq!(of(b"{\"a\":\"\xc0\x80\"}"), r#""{\"a\":\"\\u0000\"}""#);
}

/// A valid proposal is OK; each `ValidateProposal` failure the RPC can reach is -8 with Core's
/// messages.
// Core: rpc/governance.cpp v24.0.2:97-140; governance/object.cpp v24.0.2:96-299, :999-1040
#[test]
fn check_validates_proposals() {
    let (server, _) = server(Some(params()));
    assert_eq!(check(&server, &proposal(&[])).unwrap().write(), r#"{"Object status":"OK"}"#);
    let p2sh = proposal(&[("payment_address", Some(r#""8kTogU8U3EsC7fabfwSRNi7Xc1XYUfm5Tx""#))]);
    assert_eq!(check(&server, &p2sh).unwrap().write(), r#"{"Object status":"OK"}"#);
    let cases: [(Edit, &str); 15] = [
        (&[("name", Some(r#""a b""#))], "name contains invalid characters;Invalid name;"),
        (&[("name", Some(r#""""#))], "name cannot be empty;Invalid name;"),
        (
            &[("name", None)],
            "JSON value of type null is not of expected type string;name field not found;Invalid \
             name;",
        ),
        (&[("start_epoch", None)], "start_epoch field not found;Invalid start:end range;"),
        (&[("end_epoch", Some(r#""x""#))], "end_epoch field not found;Invalid start:end range;"),
        (
            &[("end_epoch", Some(&*(NOW - 100).to_string()))],
            "end_epoch <= start_epoch;Invalid start:end range;",
        ),
        (&[("payment_amount", Some("0"))], "payment_amount is negative;Invalid payment amount;"),
        (
            &[("payment_amount", Some(r#""1""#))],
            "payment_amount field not found;Invalid payment amount;",
        ),
        (
            &[("payment_address", Some(r#""a b""#))],
            "payment_address can't have whitespaces;Invalid payment address;",
        ),
        (
            &[("payment_address", Some(r#""XjBya4EnibUyxubEA8D2Y8KSrBMW1oHq5U""#))],
            "payment_address is invalid;Invalid payment address;",
        ),
        (&[("url", Some(r#""ab""#))], "url too short;Invalid URL;"),
        (&[("url", Some(r#""http://[x""#))], "url invalid;Invalid URL;"),
        (&[("url", Some(r#""a b c""#))], "url can't have whitespaces;Invalid URL;"),
        (
            &[("url", None)],
            "JSON value of type null is not of expected type string;url field not found;Invalid \
             URL;",
        ),
        (
            &[("url", Some(&*format!(r#""https://{}""#, "x".repeat(500))))],
            "data exceeds 512 characters;JSON parsing error;",
        ),
    ];
    for (edit, want) in cases {
        assert_eq!(invalid(&server, &proposal(edit)), want, "{edit:?}");
    }
    // A dangling key after the type: `name`'s lookup throws.
    assert_eq!(
        invalid(&server, r#"{"type":1,"name":"#),
        "vector::_M_range_check: __n (which is 1) >= this->size() (which is 1);name field not \
         found;Invalid name;"
    );
    assert_eq!(
        invalid(&server, &format!("[[\"proposal\",{}]]", proposal(&[]))),
        "Proposal must be a JSON object;JSON parsing error;"
    );
}

/// The expiration check reads the node clock plus the network's time offset.
// Core: governance/object.cpp v24.0.2:147-150
#[test]
fn check_expires_at_the_adjusted_time() {
    let (server, offset) = server(Some(params()));
    offset.0.store(99, Ordering::SeqCst);
    assert!(check(&server, &proposal(&[])).is_ok());
    offset.0.store(100, Ordering::SeqCst);
    assert_eq!(invalid(&server, &proposal(&[])), "expired;Invalid start:end range;");
}

/// Anything `LoadData` doesn't type as a proposal: a trigger, another or missing type, a type
/// that isn't an integer, invalid JSON, bad hex, empty data and the legacy trigger form.
// Core: governance/object.cpp v24.0.2:582-656
#[test]
fn check_refuses_other_types() {
    let (server, _) = server(Some(params()));
    for data in [
        r#"{"type":2}"#,
        r#"{"type":0}"#,
        r#"{"type":7}"#,
        r#"{"name":"x"}"#,
        r#"{"type":"1"}"#,
        r#"{"type":1.5}"#,
        r#"{"type":1e0}"#,
        "xyz",
        "{}",
        "",
        r#"[["trigger",{"type":2}]]"#,
    ] {
        assert_eq!(error(check(&server, data)), (RPC_INVALID_PARAMETER, NOT_PROPOSAL.into()));
    }
    for arg in ["7b7d0", "zz"] {
        assert_eq!(
            error(call(&server, "check", arg)),
            (RPC_INVALID_PARAMETER, NOT_PROPOSAL.into())
        );
    }
}

/// Without chain parameters a proposal is an internal bug; other types never read them.
#[test]
fn check_without_params_is_an_internal_bug() {
    let (server, _) = server(None);
    let (code, message) = error(check(&server, &proposal(&[])));
    assert_eq!(code, RPC_MISC_ERROR);
    assert!(message.starts_with("Internal bug detected: Params()"), "{message}");
    assert_eq!(error(check(&server, r#"{"type":2}"#)).0, RPC_INVALID_PARAMETER);
}

/// Both subcommands take exactly one string; the help is the spec's.
#[test]
fn arity_and_type_errors_are_the_servers() {
    let (server, _) = server(Some(params()));
    for sub in ["check", "deserialize"] {
        let help = dash_rpc_spec::command(&format!("gobject {sub}")).unwrap().help;
        let run = |params: &str| {
            error(server.execute(&JsonRpcRequest {
                method: "gobject".into(),
                params: UniValue::read(params.as_bytes()).unwrap(),
                ..Default::default()
            }))
        };
        assert_eq!(run(&format!(r#"["{sub}"]"#)), (RPC_MISC_ERROR, help.to_owned()));
        assert_eq!(run(&format!(r#"["{sub}","",""]"#)), (RPC_MISC_ERROR, help.to_owned()));
        assert!(run(&format!(r#"["{sub}",1]"#)).1.starts_with("Wrong type passed"));
    }
}
