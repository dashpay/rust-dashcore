use std::sync::Arc;

use dash_clock::MockClock;
use dash_coinjoin::dstx::PoolLimits;
use dashd_coinjoin::dstx::DstxRuntime;
use dashd_coinjoin::server::CoinJoinServer;
use dashd_coinjoin::testing::{
    FakeActiveMn, FakeChainView, FakeMempool, FakeMnLists, FakePeerSink, FakeRandom,
    FakeServerClock, SharedMeta,
};
use dashd_rpc::coinjoin::NodeCoinJoin as _;
use dashd_rpc::protocol::RPC_MISC_ERROR;
use dashd_rpc::server::RpcServer;

use super::SyncSlot;
use crate::coinjoin::role::NodeServer;
use crate::logging::Logger;
use crate::scheduler::Scheduler;
use crate::shutdown::ShutdownState;

fn table_with_sync(sync: &Arc<SyncSlot>) -> Arc<RpcServer> {
    let params = crate::chain::tests::regtest();
    let table = crate::rpc::command_table(
        &params,
        &Arc::new(Logger::new()),
        &Arc::new(ShutdownState::new()),
        &Arc::new(MockClock::new()),
        (true, &Scheduler::new()),
        &Arc::default(),
        &Arc::default(),
        sync,
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    table
}

/// Without a CoinJoin server role (non-masternode, no wallet), `getcoinjoininfo` reaches
/// `EnsureWalletContext` and answers `RPC_INTERNAL_ERROR` (`-32603`) `"Wallet context not found"`.
// Core: v24.0.6 src/rpc/coinjoin.cpp:473-490, src/wallet/rpc/util.cpp:103-107
#[test]
fn getcoinjoininfo_without_a_server_answers_the_wallet_context_error() {
    let params = crate::chain::tests::regtest();
    let table = crate::rpc::command_table(
        &params,
        &Arc::new(Logger::new()),
        &Arc::new(ShutdownState::new()),
        &Arc::new(MockClock::new()),
        (true, &Scheduler::new()),
        &Arc::default(),
        &Arc::default(),
        &Arc::default(),
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    let err = crate::chain::tests::rpc(&table, "getcoinjoininfo", "[]")
        .expect_err("without a server role, getcoinjoininfo fails");
    assert_eq!(err, (-32603, r#"{"code":-32603,"message":"Wallet context not found"}"#.into()));
}

/// Passing a parameter to `getcoinjoininfo` fails with `RPC_MISC_ERROR` (`-1`) and the spec's
/// `RPCHelpMan` help text.
// Core: v24.0.6 src/rpc/coinjoin.cpp:414-471, src/rpc/util.cpp:525-551
#[test]
fn getcoinjoininfo_with_a_parameter_answers_the_spec_help_error() {
    let table = table_with_sync(&Arc::default());
    let help = crate::chain::tests::rpc(&table, "help", r#"["getcoinjoininfo"]"#)
        .expect("help getcoinjoininfo");
    let expected = format!(r#"{{"code":{RPC_MISC_ERROR},"message":{help}}}"#);
    let err = crate::chain::tests::rpc(&table, "getcoinjoininfo", "[1]")
        .expect_err("getcoinjoininfo rejects parameters");
    assert_eq!(err, (RPC_MISC_ERROR, expected));
}

/// After `SyncSlot::detach`, `NodeCoinJoin::server_info` answers `None` and `getcoinjoininfo`
/// falls back to the `-32603` `"Wallet context not found"` error.
// Core: v24.0.6 src/rpc/coinjoin.cpp:473-490, src/init.cpp:330-333, :413
#[test]
fn sync_slot_detach_clears_coinjoin_server() {
    let limits = PoolLimits {
        min_participants: 2,
        max_participants: 2,
    };
    let server = NodeServer::new(CoinJoinServer::new(
        limits,
        FakeChainView::default(),
        FakeMnLists::default(),
        FakeActiveMn::default(),
        FakeMempool::default(),
        FakePeerSink::default(),
        FakeServerClock::at(1_700_000_000),
        FakeRandom::default(),
        SharedMeta::default(),
        Arc::new(DstxRuntime::new(limits)),
    ));
    let sync = Arc::new(SyncSlot::default());
    assert_eq!(sync.server_info(), None);
    let attached = server.clone();
    sync.attach_coinjoin(move || attached.info());
    assert!(sync.server_info().is_some());

    let table = table_with_sync(&sync);
    assert_eq!(
        crate::chain::tests::rpc(&table, "getcoinjoininfo", "[]"),
        Ok(r#"{"queue_size":0,"denomination":0.00000000,"state":"IDLE","entries_count":0}"#.into())
    );

    sync.detach();
    assert_eq!(sync.server_info(), None);
    assert_eq!(
        crate::chain::tests::rpc(&table, "getcoinjoininfo", "[]"),
        Err((-32603, r#"{"code":-32603,"message":"Wallet context not found"}"#.into()))
    );
}
