//! Dash Core's RPC server for the Rust node (A1 §2.17; PLAN RP0).
//!
//! - [`http`]: the HTTP/1.1 server of `httpserver.cpp`, with libevent's framing: bind and allow
//!   rules, the work queue (and Dash's queue for external users) and its worker threads.
//! - [`httprpc`]: the JSON-RPC endpoint of `httprpc.cpp`: authentication (`.cookie`,
//!   `-rpcuser`/`-rpcpassword`, `-rpcauth`), whitelists, batches, `/wallet/<name>`.
//! - [`rest`]: the REST interface of `rest.cpp`: its formats, errors and prefix table.
//! - [`server`]: the command table of `rpc/server.cpp`: warmup, sub-command squashing, named
//!   arguments, and the arity and type checks `RPCHelpMan` makes.
//! - [`commands`]: the commands that need no chain.
//! - [`blockchain`]: `rpc/blockchain.cpp`'s commands over the node's chain
//!   ([`blockchain::NodeChain`]).
//! - [`coinjoin`]: `rpc/coinjoin.cpp`'s `getcoinjoininfo` over the node's CoinJoin server
//!   ([`coinjoin::NodeCoinJoin`]).
//! - [`mining`]: `rpc/mining.cpp`'s commands over the same chain and the node's block
//!   assembler ([`mining::Miner`]), with [`descriptor`] and [`key_io`] for their outputs.
//! - [`peers`]: `rpc/net.cpp`'s commands over the node's network ([`peers::NodeNet`]).
//! - [`mempool`]: `rpc/mempool.cpp`'s `getrawmempool` and `getmempoolinfo` over the node's
//!   pool ([`mempool::MempoolView`]).
//! - [`dash`]: `rpc/node.cpp`'s Dash commands over the node's sync ([`dash::NodeSync`]).
//! - [`masternode`]: `rpc/masternode.cpp`'s `masternode connect` and `masternode status` over
//!   the node's network ([`peers::NodeNet`]) and active masternode ([`masternode::NodeMasternode`]).
//! - [`wallet`]: `wallet/rpc/*.cpp`'s commands over the node's wallet service
//!   (`dashd_wallet_api`).
//! - [`warnings`]: the node's warnings the chain and network commands report.
//! - `zmq` (feature `zmq`): the ZMTP 3.x PUB codec and sockets of Core's ZMQ notifications.
//!
//! Descriptors, signing and PSBTs are `dash-signing`'s, re-exported here.
//!
//! JSON values are Core's `UniValue` ([`UniValue`]): numbers keep their text, so a reply writes
//! a number exactly as Core does.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions), not(clippy)))]
compile_error!("the `test-hooks` feature is for tests only; build without it");

use dash_signing::secret::SecretMemory;
use dashd_lockedpool::Secure;

pub mod auth;
pub mod blockchain;
pub mod coinjoin;
pub mod commands;
pub mod core_write;
pub mod dash;
pub mod evo;
pub mod governance;
pub mod http;
pub mod httprpc;
pub mod indexes;
pub mod masternode;
pub mod mempool;
pub mod mining;
pub mod net;
pub mod peers;
pub mod protocol;
pub mod rawtransaction;
pub mod request;
pub mod rest;
pub mod server;
pub mod signer;
pub mod util;
pub mod wallet;
pub mod warnings;
#[cfg(feature = "zmq")]
pub mod zmq;

#[cfg(test)]
mod testutil;

pub use dash_args::univalue::SettingsValue as UniValue;
pub use dash_signing::{bech32, descriptor, key_io, message, psbt, sign};

/// The locked pool, for the key data the commands decode ([`key_io::KeyIoParams`]).
pub static KEY_MEMORY: SecretMemory = SecretMemory {
    key: || Box::new(Secure::<32>::zeroed()),
    hash: || Box::new(Secure::<64>::zeroed()),
};

/// Where an internal bug is reported (Core's `PACKAGE_BUGREPORT`).
pub const BUG_REPORT_URL: &str = "https://github.com/dashpay/rust-dashcore/issues";
