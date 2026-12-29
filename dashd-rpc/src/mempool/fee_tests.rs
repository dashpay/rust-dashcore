//! `estimatesmartfee` and `estimaterawfee` over a fake estimator: Core's argument checks, error
//! codes and texts, and result shapes in key order.

use std::sync::Mutex;

use super::*;
use crate::protocol::{RPC_MISC_ERROR, RPC_TYPE_ERROR};
use crate::request::JsonRpcRequest;
use crate::testutil::FakeControl;

/// Short, medium and long track 12, 48 and 1008 targets, as Core's horizons do.
struct FakeEstimator {
    smart: (i64, i32),
    raw: RawFeeEstimate,
    calls: Mutex<Vec<String>>,
}

impl FeeEstimatorView for FakeEstimator {
    fn highest_target_tracked(&self, horizon: usize) -> u32 {
        [12, 48, 1008][horizon]
    }
    fn estimate_smart_fee(&self, conf_target: u32, conservative: bool) -> (i64, i32) {
        self.calls.lock().unwrap().push(format!("smart {conf_target} {conservative}"));
        self.smart
    }
    fn estimate_raw_fee(&self, conf_target: u32, threshold: f64, horizon: usize) -> RawFeeEstimate {
        self.calls.lock().unwrap().push(format!("raw {conf_target} {threshold} {horizon}"));
        self.raw
    }
}

struct FakeNode {
    estimator: Option<Arc<FakeEstimator>>,
    floors: (i64, i64),
}

impl FeeEstimation for FakeNode {
    fn fee_estimator(&self) -> Option<Arc<dyn FeeEstimatorView>> {
        self.estimator.clone().map(|e| e as _)
    }
    fn fee_floors(&self) -> (i64, i64) {
        self.floors
    }
}

const PASS: FeeBucket = FeeBucket {
    start: 1102.5,
    end: 1157.625,
    within_target: 3.004,
    total_confirmed: 3.0,
    in_mempool: 0.0,
    left_mempool: 0.125,
};

fn fail() -> FeeBucket {
    FeeBucket {
        start: -1.0,
        end: -1.0,
        ..FeeBucket::default()
    }
}

fn estimator(smart: (i64, i32), fee_per_k: i64, fail: FeeBucket) -> Arc<FakeEstimator> {
    Arc::new(FakeEstimator {
        smart,
        raw: RawFeeEstimate {
            fee_per_k,
            decay: 0.962,
            scale: 1,
            pass: PASS,
            fail,
        },
        calls: Mutex::default(),
    })
}

fn server(estimator: Option<Arc<FakeEstimator>>, floors: (i64, i64)) -> RpcServer {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_fee_commands(
        &server,
        Arc::new(FakeNode {
            estimator,
            floors,
        }),
    );
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, method: &str, params: &str) -> Result<String, (i32, String)> {
    server
        .execute(&JsonRpcRequest {
            method: method.into(),
            params: UniValue::read(params.as_bytes()).expect("JSON"),
            ..Default::default()
        })
        .map(|v| v.write())
        .map_err(|e| {
            let code = e.code();
            match e {
                RpcError::Json {
                    message,
                    ..
                }
                | RpcError::Type(message)
                | RpcError::Runtime(message) => (code, message),
            }
        })
}

/// `EnsureAnyFeeEstimator` before any argument is read.
#[test]
fn without_an_estimator_both_commands_are_disabled() {
    let s = server(None, (0, 1_000));
    for (method, params) in [("estimatesmartfee", "[0]"), ("estimaterawfee", "[2000, 7]")] {
        let disabled = Err((RPC_INTERNAL_ERROR, "Fee estimation disabled".to_owned()));
        assert_eq!(call(&s, method, params), disabled, "{method}");
    }
}

/// The arity and type checks give the help and Core's wrong-type text; `ParseConfirmTarget`
/// takes 1 to the long horizon's 1008; the mode is one of three, in any case.
#[test]
fn the_argument_checks_are_cores() {
    let est = estimator((0, 2), 0, fail());
    let s = server(Some(Arc::clone(&est)), (0, 1_000));
    let help = |m| dash_rpc_spec::command(m).unwrap().help.to_owned();
    assert_eq!(call(&s, "estimatesmartfee", "[]"), Err((RPC_MISC_ERROR, help("estimatesmartfee"))));
    assert_eq!(
        call(&s, "estimaterawfee", "[1, 1, 1]"),
        Err((RPC_MISC_ERROR, help("estimaterawfee")))
    );
    let wrong = call(&s, "estimatesmartfee", r#"["1"]"#).unwrap_err();
    assert_eq!(wrong.0, RPC_TYPE_ERROR);
    let range =
        |m| Err((RPC_INVALID_PARAMETER, format!("Invalid conf_target, must be between 1 and {m}")));
    for target in ["0", "-1", "1009"] {
        assert_eq!(call(&s, "estimatesmartfee", &format!("[{target}]")), range(1008));
        assert_eq!(call(&s, "estimaterawfee", &format!("[{target}]")), range(1008));
    }
    let big = Err((RPC_MISC_ERROR, "JSON integer out of range".to_owned()));
    assert_eq!(call(&s, "estimatesmartfee", "[4294967297]"), big);
    let mode = Err((
        RPC_INVALID_PARAMETER,
        r#"Invalid estimate_mode parameter, must be one of: "unset", "economical", "conservative""#
            .to_owned(),
    ));
    assert_eq!(call(&s, "estimatesmartfee", r#"[1, "foo"]"#), mode);
    for (mode, conservative) in [("ECONOMICAL", false), ("unset", true), ("Conservative", true)] {
        call(&s, "estimatesmartfee", &format!(r#"[3, "{mode}"]"#)).unwrap();
        assert_eq!(est.calls.lock().unwrap().pop().unwrap(), format!("smart 3 {conservative}"));
    }
    call(&s, "estimatesmartfee", "[1008]").unwrap();
    assert_eq!(est.calls.lock().unwrap().pop().unwrap(), "smart 1008 true");
    let invalid = Err((RPC_INVALID_PARAMETER, "Invalid threshold".to_owned()));
    assert_eq!(call(&s, "estimaterawfee", "[1, 1.01]"), invalid);
    assert_eq!(call(&s, "estimaterawfee", "[1, -0.01]"), invalid);
    let out = Err((RPC_MISC_ERROR, "JSON double out of range".to_owned()));
    assert_eq!(call(&s, "estimaterawfee", "[1, 1e999]"), out);
    call(&s, "estimaterawfee", "[1, 1e-400]").unwrap();
    assert_eq!(est.calls.lock().unwrap().pop().unwrap(), "raw 1 0 2");
}

/// `UniValue::get_real` on a non-number is `checkType`'s type error, and an underflow reads as
/// zero, as libstdc++'s `operator>>` gives it.
// Core: univalue/lib/univalue_get.cpp:32-44, :72-79; univalue/lib/univalue.cpp:210-216 at
// v24.0.2
#[test]
fn get_real_matches_cores_univalue() {
    let wrong = "JSON value of type string is not of expected type number";
    assert_eq!(get_real(&UniValue::from("0.5")), Err(RpcError::Type(wrong.into())));
    for (text, value) in [("1e-400", 0.0), ("4.9e-324", 4.9e-324), ("0.5", 0.5)] {
        let v = UniValue::from_num_str(text).unwrap();
        assert_eq!(get_real(&v), Ok(value), "{text}");
    }
}

/// A found estimate is raised to the larger floor, in DASH/kB; none gives Core's error, and
/// `blocks` is the returned target either way.
#[test]
fn estimatesmartfee_applies_the_pool_floors() {
    let s = server(Some(estimator((1_234, 6), 0, fail())), (0, 1_000));
    assert_eq!(
        call(&s, "estimatesmartfee", "[6]"),
        Ok(r#"{"feerate":0.00001234,"blocks":6}"#.into())
    );
    let s = server(Some(estimator((1_234, 6), 0, fail())), (5_000, 1_000));
    assert_eq!(
        call(&s, "estimatesmartfee", "[6]"),
        Ok(r#"{"feerate":0.00005000,"blocks":6}"#.into())
    );
    let s = server(Some(estimator((900, 2), 0, fail())), (0, 1_000));
    assert_eq!(
        call(&s, "estimatesmartfee", "[1]"),
        Ok(r#"{"feerate":0.00001000,"blocks":2}"#.into())
    );
    let s = server(Some(estimator((0, 2), 0, fail())), (5_000, 1_000));
    let none = r#"{"errors":["Insufficient data or no feerate found"],"blocks":2}"#;
    assert_eq!(call(&s, "estimatesmartfee", "[1]"), Ok(none.into()));
}

/// Only the horizons tracking the target answer; a found feerate gives its pass range and a fail
/// range unless every bucket passed, rounded as Core rounds; none gives the fail range and
/// Core's error.
#[test]
fn estimaterawfee_reports_each_tracking_horizon() {
    let est = estimator((0, 0), 1_100, fail());
    let s = server(Some(Arc::clone(&est)), (0, 1_000));
    let pass = r#"{"startrange":1103,"endrange":1158,"withintarget":3,"totalconfirmed":3,"inmempool":0,"leftmempool":0.13}"#;
    let found = format!(r#"{{"feerate":0.00001100,"decay":0.962,"scale":1,"pass":{pass}}}"#);
    let want = format!(r#"{{"medium":{found},"long":{found}}}"#);
    assert_eq!(call(&s, "estimaterawfee", "[13]"), Ok(want));
    assert_eq!(*est.calls.lock().unwrap(), ["raw 13 0.95 1", "raw 13 0.95 2"]);
    let s = server(Some(estimator((0, 0), 1_100, PASS)), (0, 1_000));
    let both =
        format!(r#"{{"feerate":0.00001100,"decay":0.962,"scale":1,"pass":{pass},"fail":{pass}}}"#);
    assert_eq!(call(&s, "estimaterawfee", "[100, 0.5]"), Ok(format!(r#"{{"long":{both}}}"#)));
    let s = server(Some(estimator((0, 0), 0, fail())), (0, 1_000));
    let fail = r#"{"startrange":-1,"endrange":-1,"withintarget":0,"totalconfirmed":0,"inmempool":0,"leftmempool":0}"#;
    let error = r#"["Insufficient data or no feerate found which meets threshold"]"#;
    let none = format!(r#"{{"decay":0.962,"scale":1,"fail":{fail},"errors":{error}}}"#);
    assert_eq!(
        call(&s, "estimaterawfee", "[1, 0]"),
        Ok(format!(r#"{{"short":{none},"medium":{none},"long":{none}}}"#))
    );
}

/// A NaN in the estimator's state reaches `UniValue(double)`, which throws as Core's does.
#[test]
fn a_nan_decay_is_a_runtime_error() {
    let est = Arc::new(FakeEstimator {
        smart: (0, 0),
        raw: RawFeeEstimate {
            decay: f64::NAN,
            ..estimator((0, 0), 0, fail()).raw
        },
        calls: Mutex::default(),
    });
    let s = server(Some(est), (0, 1_000));
    let nan = Err((RPC_MISC_ERROR, "The string 'nan' is not a valid JSON number".to_owned()));
    assert_eq!(call(&s, "estimaterawfee", "[1]"), nan);
}
