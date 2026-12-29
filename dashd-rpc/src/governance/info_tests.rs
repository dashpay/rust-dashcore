use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dash_dml::{MnList, MnType, testkit};
use dash_governance::GovParams;
use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};
use dash_primitives::BlockHash;

use super::{
    GovernanceChainRead, GovernanceRead, NodeGovernanceRead, register_governance_commands,
    register_governance_info_commands,
};
use crate::UniValue;
use crate::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

/// The active tip, counting its reads.
struct FakeChain {
    tip: Option<(i32, Arc<MnList>)>,
    reads: AtomicUsize,
}

impl GovernanceChainRead for FakeChain {
    fn tip(&self) -> Option<(i32, Arc<MnList>)> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.tip.clone()
    }
}

/// `govman` never constructed: governance plays no part in these commands.
struct NoGovman;

impl NodeGovernanceRead for NoGovman {
    fn govman(&self) -> Option<Arc<dyn GovernanceRead>> {
        panic!("getgovernanceinfo and getsuperblockbudget never read node.govman")
    }
}

fn params(network: Network, options: &[(ChainOption, &str)]) -> GovParams {
    let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
    for (option, value) in options {
        builder = builder.arg(*option, *value);
    }
    GovParams::from_chain_params(&builder.build().unwrap()).unwrap()
}

fn regtest() -> GovParams {
    params(Network::Regtest, &[])
}

/// `-budgetparams=10:10:40`, with V20 (and MN_RR, which may not precede it) at `v20`.
fn budget_v20(v20: u32) -> GovParams {
    let v20 = format!("v20@{v20}");
    let mn_rr = v20.replace("v20", "mn_rr");
    let builder = ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
        .arg(ChainOption::BudgetParams, "10:10:40")
        .arg(ChainOption::TestActivationHeight, v20)
        .arg(ChainOption::TestActivationHeight, mn_rr);
    GovParams::from_chain_params(&builder.build().unwrap()).unwrap()
}

/// Three regular masternodes and an evonode: a valid weight of 7.
fn list() -> Arc<MnList> {
    let mut list = MnList::new(BlockHash::from([0; 32]), 200, 0);
    for n in 1..=3 {
        list.insert_for_tests(testkit::dmn(n, MnType::Regular));
    }
    list.insert_for_tests(testkit::dmn(4, MnType::Evo));
    Arc::new(list)
}

fn server(chain: Arc<FakeChain>, p: Option<GovParams>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_governance_commands(&server, Arc::new(NoGovman), Arc::clone(&chain) as _);
    register_governance_info_commands(&server, chain, p);
    server.start();
    server.set_warmup_finished();
    server
}

fn chain_at(height: i32) -> Arc<FakeChain> {
    Arc::new(FakeChain {
        tip: Some((height, list())),
        reads: AtomicUsize::new(0),
    })
}

fn call(server: &RpcServer, method: &str, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: method.into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn text(server: &RpcServer, method: &str, params: &str) -> String {
    call(server, method, params).unwrap_or_else(|e| panic!("{method} {params}: {e:?}")).write()
}

fn error(server: &RpcServer, method: &str, params: &str) -> (i32, String) {
    let err = call(server, method, params).unwrap_err();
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

fn budget(server: &RpcServer, height: i64) -> String {
    text(server, "getsuperblockbudget", &format!("[{height}]"))
}

/// Every field in Core's order, before the first superblock and after it; the threshold is the
/// valid weight over 10 (7 / 10 = 0 here). The budgets are dashd v24.0.3's.
// Core: rpc/governance.cpp v24.0.2:968-988
#[test]
fn getgovernanceinfo_renders_cores_fields_in_order() {
    let chain = chain_at(0);
    let s = server(Arc::clone(&chain), Some(regtest()));
    assert_eq!(
        text(&s, "getgovernanceinfo", "[]"),
        r#"{"governanceminquorum":1,"proposalfee":1.00000000,"superblockcycle":20,"superblockmaturitywindow":10,"lastsuperblock":0,"nextsuperblock":1500,"fundingthreshold":0,"governancebudget":10.26521020}"#
    );
    assert_eq!(chain.reads.load(Ordering::SeqCst), 1);
    let s = server(chain_at(1519), Some(regtest()));
    assert_eq!(
        text(&s, "getgovernanceinfo", "[]"),
        r#"{"governanceminquorum":1,"proposalfee":1.00000000,"superblockcycle":20,"superblockmaturitywindow":10,"lastsuperblock":1500,"nextsuperblock":1520,"fundingthreshold":0,"governancebudget":9.53198100}"#
    );
    let s = server(chain_at(40), Some(budget_v20(440)));
    assert!(text(&s, "getgovernanceinfo", "[]").contains(
        r#""lastsuperblock":40,"nextsuperblock":60,"fundingthreshold":0,"governancebudget":1000.00000000}"#
    ));
}

/// The threshold counts weights: ten evonodes weigh 40.
#[test]
fn fundingthreshold_is_the_valid_weight_over_ten() {
    let mut l = MnList::new(BlockHash::from([0; 32]), 200, 0);
    for n in 1..=10 {
        l.insert_for_tests(testkit::dmn(n, MnType::Evo));
    }
    let s = server(
        Arc::new(FakeChain {
            tip: Some((0, Arc::new(l))),
            reads: AtomicUsize::new(0),
        }),
        Some(regtest()),
    );
    assert!(text(&s, "getgovernanceinfo", "[]").contains(r#""fundingthreshold":4,"#));
}

/// The argument's `getInt<int>` errors, the arity's help and -8 below 0.
// Core: rpc/governance.cpp v24.0.2:1009-1012; univalue/include/univalue.h
#[test]
fn getsuperblockbudget_argument_errors_are_cores() {
    let s = server(chain_at(0), Some(regtest()));
    let range = (RPC_INVALID_PARAMETER, "Block height out of range".to_owned());
    assert_eq!(error(&s, "getsuperblockbudget", "[-1]"), range);
    assert_eq!(error(&s, "getsuperblockbudget", "[-2147483648]"), range);
    for p in ["[2147483648]", "[-2147483649]", "[1.0]", "[1e3]", "[9223372036854775808]"] {
        assert_eq!(
            error(&s, "getsuperblockbudget", p),
            (RPC_MISC_ERROR, "JSON integer out of range".to_owned()),
            "{p}"
        );
    }
    let (code, message) = error(&s, "getsuperblockbudget", r#"["5"]"#);
    assert_eq!(code, crate::protocol::RPC_TYPE_ERROR);
    assert_eq!(
        message,
        "Wrong type passed:\n{\n    \"Position 1 (index)\": \"JSON value of type string is not of expected type number\"\n}"
    );
    let help = dash_rpc_spec::command("getsuperblockbudget").unwrap().help;
    assert_eq!(error(&s, "getsuperblockbudget", "[]"), (RPC_MISC_ERROR, help.to_owned()));
    assert_eq!(error(&s, "getsuperblockbudget", "[1,2]"), (RPC_MISC_ERROR, help.to_owned()));
    let help = dash_rpc_spec::command("getgovernanceinfo").unwrap().help;
    assert_eq!(error(&s, "getgovernanceinfo", "[1]"), (RPC_MISC_ERROR, help.to_owned()));
    assert_eq!(text(&s, "getsuperblockbudget", r#"{"index":1500}"#), "10.26521020");
    assert_eq!(text(&s, "getsuperblockbudget", "[-0]"), "0.00000000");
}

/// 0 off a superblock height (below the start, or off the cycle); the limit on one. The values
/// are dashd v24.0.3's.
// Core: governance/superblock.cpp v24.0.2:145-163
#[test]
fn getsuperblockbudget_on_and_off_superblock_heights() {
    let s = server(chain_at(0), Some(regtest()));
    for h in [0, 1, 20, 1480, 1501, 1510] {
        assert_eq!(budget(&s, h), "0.00000000", "{h}");
    }
    assert_eq!(budget(&s, 1500), "10.26521020");
}

/// V20 doubles the treasury share from the superblock height it is active at: 440 as V20Height
/// against 440 as V20Height - 1. The values are dashd v24.0.3's under the same parameters.
// Core: governance/superblock.cpp v24.0.2:153-158
#[test]
fn getsuperblockbudget_across_v20() {
    let at = server(chain_at(0), Some(budget_v20(440)));
    let before = server(chain_at(0), Some(budget_v20(441)));
    for s in [&at, &before] {
        assert_eq!(budget(s, 20), "0.00000000");
        assert_eq!(budget(s, 40), "1000.00000000");
        assert_eq!(budget(s, 420), "862.24489780");
        assert_eq!(budget(s, 460), "16.01311960");
    }
    assert_eq!(budget(&at, 440), "17.24489800");
    assert_eq!(budget(&before, 440), "862.24489780");
}

/// Heights up to `i32::MAX` answer what dashd v24.0.3 does, without a panic.
#[test]
fn getsuperblockbudget_at_extreme_heights() {
    let s = server(chain_at(0), Some(regtest()));
    assert_eq!(budget(&s, 2_147_483_640), "0.00000040");
    for h in [2_147_483_630, 2_147_483_646, 2_147_483_647] {
        assert_eq!(budget(&s, h), "0.00000000", "{h}");
    }
    let testnet = server(chain_at(0), Some(params(Network::Testnet3, &[])));
    assert_eq!(budget(&testnet, 4200), "1200.00000000");
    assert_eq!(budget(&testnet, 1_987_776), "12.31825224");
    assert_eq!(budget(&testnet, 2_147_482_776), "0.00000048");
    assert_eq!(budget(&testnet, 2_147_483_647), "0.00000000");
    // dashd v24.0.3 spins forever on testnet superblocks above 2147483584 (Core's halving loop
    // wraps its `int`); rdashd answers the declined value.
    for h in [2_147_483_568, 2_147_483_592, 2_147_483_616, 2_147_483_640] {
        assert_eq!(budget(&testnet, h), "0.00000048", "{h}");
    }
    let main = server(chain_at(0), Some(params(Network::Main, &[])));
    for h in [4200, 1_987_776, 2_147_466_000, 2_147_483_647] {
        assert_eq!(budget(&main, h), "0.00000000", "{h}");
    }
    assert_eq!(budget(&main, 2_147_468_456), "0.00033232");
    for h in (0..=i32::MAX).rev().step_by(9_999_991).chain([i32::MAX - 19, 1500]) {
        for p in [&s, &testnet, &main] {
            call(p, "getsuperblockbudget", &format!("[{h}]")).unwrap();
        }
    }
}

/// A superblock at height 0 (`-budgetparams=…:0`) makes Core's subsidy code assert and dashd
/// abort; rdashd answers -32603 with the internal-bug text (DEC-2381 Q9).
#[test]
fn superblock_at_height_zero_is_an_internal_error() {
    let p = params(Network::Regtest, &[(ChainOption::BudgetParams, "10:10:0")]);
    let s = server(chain_at(0), Some(p));
    let (code, message) = error(&s, "getsuperblockbudget", "[0]");
    assert_eq!(code, RPC_INTERNAL_ERROR);
    assert!(message.starts_with("Internal bug detected: isDevnet\n"), "{message}");
    assert_eq!(budget(&s, 20), "1000.00000000");
    assert!(text(&s, "getgovernanceinfo", "[]").contains(
        r#""lastsuperblock":0,"nextsuperblock":20,"fundingthreshold":0,"governancebudget":1000.00000000}"#
    ));
}

/// Without `govman` (governance off, or the slot not attached) both commands answer as with it:
/// Core's handlers never read it. Without a tip or the parameters, Core's checks fail.
#[test]
fn governance_off_and_missing_reads() {
    let s = server(chain_at(0), Some(regtest()));
    assert!(text(&s, "getgovernanceinfo", "[]").contains(r#""nextsuperblock":1500,"#));
    assert_eq!(budget(&s, 1500), "10.26521020");
    let s = server(
        Arc::new(FakeChain {
            tip: None,
            reads: AtomicUsize::new(0),
        }),
        Some(regtest()),
    );
    let (code, message) = error(&s, "getgovernanceinfo", "[]");
    assert_eq!(code, RPC_MISC_ERROR);
    assert!(message.starts_with("Internal bug detected: chainman.ActiveChain().Tip()\n"));
    assert_eq!(budget(&s, 1500), "10.26521020");
    let s = server(chain_at(0), None);
    for (method, p) in [("getgovernanceinfo", "[]"), ("getsuperblockbudget", "[1500]")] {
        let (code, message) = error(&s, method, p);
        assert_eq!(code, RPC_MISC_ERROR);
        assert!(message.starts_with("Internal bug detected: Params()\n"), "{message}");
    }
    assert_eq!(
        error(&s, "getsuperblockbudget", "[-1]"),
        (RPC_INVALID_PARAMETER, "Block height out of range".to_owned())
    );
}

/// Superblock heights that overflow `int` answer -32603 with the internal-bug text (DEC-2381 Q9,
/// DEC-2421): a start whose first superblock passes `i32::MAX`, and a tip whose next one does.
// Core: governance/superblock.cpp v24.0.2:126-143
#[test]
fn overflowing_superblock_heights_are_an_internal_error() {
    let starts = ["2147483641", "2147483647"];
    let cases =
        starts.map(|start| (0, budget_start(start))).into_iter().chain([(i32::MAX, regtest())]);
    for (tip, p) in cases {
        let s = server(chain_at(tip), Some(p));
        let (code, message) = error(&s, "getgovernanceinfo", "[]");
        assert_eq!(code, RPC_INTERNAL_ERROR, "{tip}");
        assert!(
            message.starts_with("Internal bug detected: nearest superblock heights fit in int\n"),
            "{message}"
        );
    }
}

/// The largest start and tip that still fit answer the unchecked heights.
#[test]
fn superblock_heights_at_the_top_of_int() {
    let top = i32::MAX - i32::MAX % 20;
    for (tip, p) in [
        (0, budget_start("2147483640")),
        (top - 1, regtest()),
        (top - 1, budget_start("2147483640")),
    ] {
        let (last, next) = dash_governance::trigger::nearest_superblock_heights(tip, &p);
        let s = server(chain_at(tip), Some(p));
        let expected = format!(r#""lastsuperblock":{last},"nextsuperblock":{next},"#);
        assert!(text(&s, "getgovernanceinfo", "[]").contains(&expected), "{tip}");
    }
}

/// `-budgetparams=10:10:<start>`: the regtest builder takes any non-negative `int` start.
fn budget_start(start: &str) -> GovParams {
    params(Network::Regtest, &[(ChainOption::BudgetParams, &format!("10:10:{start}"))])
}
