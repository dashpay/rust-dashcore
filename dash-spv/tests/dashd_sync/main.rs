//! SPV sync tests using dashd.
//!
//! These tests verify SPV sync scenarios against a dashd instance.

mod helpers;
mod rdashd_sut;
mod setup;
#[macro_use]
mod sut;
mod tests_basic;
mod tests_disconnect;
mod tests_fork;
mod tests_handshake;
mod tests_mempool;
mod tests_multi_wallet;
mod tests_node_start;
mod tests_restart;
mod tests_slow_peer;
// SIGSTOP freezes dashd, and Windows has no equivalent.
#[cfg(unix)]
mod tests_stall;
mod tests_transaction;

type Net = dash_spv::network::SpvRouter;
