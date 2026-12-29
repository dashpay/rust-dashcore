//! The node-side CoinJoin RPC of `rpc/coinjoin.cpp`: `getcoinjoininfo` (BL-695). Its wallet half
//! is beside the other commands of the mixing client.
// Core: v24.0.6 src/rpc/coinjoin.cpp:473-490, src/coinjoin/server.cpp:1373-1381,
// src/wallet/rpc/util.cpp:103-107

use std::sync::Arc;

use crate::UniValue;
use crate::peers::amount;
use crate::protocol::{RPC_INTERNAL_ERROR, RpcError};
use crate::request::JsonRpcRequest;
use crate::server::{Command, RpcServer};
use crate::wallet::{WalletRpc, coinjoin_info};

/// `CCoinJoinServer::GetJsonInfo`'s fields on a masternode.
// Core: v24.0.6 src/coinjoin/server.cpp:1373-1381
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinJoinServerInfo {
    /// `m_queueman.GetQueueSize()`.
    pub queue_size: usize,
    /// `CoinJoin::DenominationToAmount(nSessionDenom)`, in duffs.
    pub denomination: i64,
    /// `GetStateString()`.
    pub state: &'static str,
    /// `GetEntriesCount()`.
    pub entries_count: usize,
}

/// The node's `NodeContext::active_ctx->GetCJServer()`, as `getcoinjoininfo` reads it.
pub trait NodeCoinJoin: Send + Sync {
    /// `Some` when the node has a CoinJoin server role (a masternode); `None` otherwise.
    fn server_info(&self) -> Option<CoinJoinServerInfo>;

    /// The wallet's commands; `None` on a node without a wallet.
    fn wallet(&self) -> Option<Arc<WalletRpc>> {
        None
    }
}

/// Registers every command of this module on `server`.
pub fn register_coinjoin_commands(server: &RpcServer, coinjoin: Arc<dyn NodeCoinJoin>) {
    server.append_command(Command::new("getcoinjoininfo", move |request| {
        getcoinjoininfo(&*coinjoin, request)
    }));
}

/// Core's `getcoinjoininfo`: on a masternode, `CCoinJoinServer::GetJsonInfo`; without a server
/// role, that of the request's wallet. `GetWalletForJSONRPCRequest` reaches `EnsureWalletContext`,
/// which throws `RPC_INTERNAL_ERROR` (`"Wallet context not found"`) on a node without a wallet.
// Core: v24.0.6 src/rpc/coinjoin.cpp:473-490, src/coinjoin/server.cpp:1373-1381,
// src/wallet/rpc/util.cpp:103-107
fn getcoinjoininfo(
    coinjoin: &dyn NodeCoinJoin,
    request: &JsonRpcRequest,
) -> Result<UniValue, RpcError> {
    let Some(info) = coinjoin.server_info() else {
        let wallet = coinjoin.wallet();
        let wallet =
            wallet.ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Wallet context not found"))?;
        return coinjoin_info(&wallet, request);
    };
    let mut obj = UniValue::new_object();
    obj.push_kv_end("queue_size", (info.queue_size as u64).into());
    obj.push_kv_end("denomination", amount(info.denomination));
    obj.push_kv_end("state", info.state.into());
    obj.push_kv_end("entries_count", (info.entries_count as u64).into());
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{CoinJoinServerInfo, NodeCoinJoin, register_coinjoin_commands};
    use crate::UniValue;
    use crate::protocol::{RPC_INTERNAL_ERROR, RPC_MISC_ERROR, RpcError};
    use crate::request::JsonRpcRequest;
    use crate::server::RpcServer;
    use crate::testutil::FakeControl;

    struct FakeCoinJoin(Mutex<Option<CoinJoinServerInfo>>);

    impl NodeCoinJoin for FakeCoinJoin {
        fn server_info(&self) -> Option<CoinJoinServerInfo> {
            *self.0.lock().unwrap()
        }
    }

    fn server(info: Option<CoinJoinServerInfo>) -> (Arc<RpcServer>, Arc<FakeCoinJoin>) {
        let fake = Arc::new(FakeCoinJoin(Mutex::new(info)));
        let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
        register_coinjoin_commands(&server, Arc::clone(&fake) as _);
        server.start();
        server.set_warmup_finished();
        (server, fake)
    }

    fn call(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
        server.execute(&JsonRpcRequest {
            method: "getcoinjoininfo".into(),
            params: UniValue::read(params.as_bytes()).unwrap(),
            ..Default::default()
        })
    }

    /// On a masternode, `getcoinjoininfo` answers Core's four keys in exact order with
    /// `ValueFromAmount` formatting (eight decimal places).
    // Core: v24.0.6 src/rpc/coinjoin.cpp:473-479, src/coinjoin/server.cpp:1373-1381
    #[test]
    fn masternode_answer_keeps_key_order_and_amount_formatting() {
        let (server, fake) = server(Some(CoinJoinServerInfo {
            queue_size: 0,
            denomination: 0,
            state: "IDLE",
            entries_count: 0,
        }));
        assert_eq!(
            call(&server, "[]").unwrap().write(),
            r#"{"queue_size":0,"denomination":0.00000000,"state":"IDLE","entries_count":0}"#
        );

        *fake.0.lock().unwrap() = Some(CoinJoinServerInfo {
            queue_size: 3,
            denomination: 100_001,
            state: "ACCEPTING_ENTRIES",
            entries_count: 2,
        });
        assert_eq!(
            call(&server, "[]").unwrap().write(),
            r#"{"queue_size":3,"denomination":0.00100001,"state":"ACCEPTING_ENTRIES","entries_count":2}"#
        );
    }

    /// Each `PoolState::as_str` value is passed through unchanged as the `state` field.
    // Core: v24.0.6 src/coinjoin/server.cpp:1379, src/coinjoin/coinjoin.cpp:238-254
    #[test]
    fn each_pool_state_string_passes_through() {
        let (server, fake) = server(None);
        for state in ["IDLE", "QUEUE", "ACCEPTING_ENTRIES", "SIGNING", "ERROR"] {
            *fake.0.lock().unwrap() = Some(CoinJoinServerInfo {
                queue_size: 1,
                denomination: 1_000_010,
                state,
                entries_count: 1,
            });
            assert_eq!(
                call(&server, "[]").unwrap().write(),
                format!(
                    r#"{{"queue_size":1,"denomination":0.01000010,"state":"{state}","entries_count":1}}"#
                )
            );
        }
    }

    /// Without a server role, `getcoinjoininfo` answers `RPC_INTERNAL_ERROR` (-32603)
    /// `"Wallet context not found"`.
    // Core: v24.0.6 src/rpc/coinjoin.cpp:473-490, src/wallet/rpc/util.cpp:103-107
    #[test]
    fn without_server_answers_wallet_context_error() {
        let (server, _) = server(None);
        let err = call(&server, "[]").unwrap_err();
        assert_eq!(err, RpcError::new(RPC_INTERNAL_ERROR, "Wallet context not found"));
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert_eq!(
            err.to_object().write(),
            r#"{"code":-32603,"message":"Wallet context not found"}"#
        );
    }

    /// Passing a parameter to `getcoinjoininfo` fails with Core's `RPCHelpMan` help text.
    // Core: v24.0.6 src/rpc/coinjoin.cpp:414-471, src/rpc/util.cpp:525-551
    #[test]
    fn parameter_fails_with_spec_help_error() {
        let (server, _) = server(None);
        let err = call(&server, "[1]").unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR);
        assert_eq!(
            err,
            RpcError::Runtime(dash_rpc_spec::command("getcoinjoininfo").unwrap().help.to_owned())
        );
    }
}
