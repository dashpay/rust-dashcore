//! The dashd sync suite of `dashd_sync`, on the network before the router (`legacy-net`).

#[path = "../dashd_sync/helpers.rs"]
mod helpers;
#[path = "../dashd_sync/rdashd_sut.rs"]
mod rdashd_sut;
#[path = "../dashd_sync/setup.rs"]
mod setup;
#[path = "../dashd_sync/sut.rs"]
#[macro_use]
mod sut;
#[path = "../dashd_sync/tests_basic.rs"]
mod tests_basic;
#[path = "../dashd_sync/tests_disconnect.rs"]
mod tests_disconnect;
#[path = "../dashd_sync/tests_fork.rs"]
mod tests_fork;
#[path = "../dashd_sync/tests_handshake.rs"]
mod tests_handshake;
#[path = "../dashd_sync/tests_mempool.rs"]
mod tests_mempool;
#[path = "../dashd_sync/tests_multi_wallet.rs"]
mod tests_multi_wallet;
#[path = "../dashd_sync/tests_node_start.rs"]
mod tests_node_start;
#[path = "../dashd_sync/tests_restart.rs"]
mod tests_restart;
#[path = "../dashd_sync/tests_slow_peer.rs"]
mod tests_slow_peer;
#[cfg(unix)]
#[path = "../dashd_sync/tests_stall.rs"]
mod tests_stall;
#[path = "../dashd_sync/tests_transaction.rs"]
mod tests_transaction;

type Net = dash_spv::network::PeerNetworkManager;
