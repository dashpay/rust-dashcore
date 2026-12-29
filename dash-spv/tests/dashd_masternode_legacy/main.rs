//! The masternode suite of `dashd_masternode`, on the network before the router (`legacy-net`).

#[path = "../dashd_masternode/helpers.rs"]
mod helpers;
#[path = "../dashd_masternode/setup.rs"]
mod setup;
#[path = "../dashd_masternode/tests_chainlock.rs"]
mod tests_chainlock;
#[path = "../dashd_masternode/tests_instantsend.rs"]
mod tests_instantsend;
#[path = "../dashd_masternode/tests_restart.rs"]
mod tests_restart;
#[path = "../dashd_masternode/tests_sync.rs"]
mod tests_sync;

type Net = dash_spv::network::PeerNetworkManager;
