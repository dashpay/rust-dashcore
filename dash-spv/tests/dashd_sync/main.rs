//! SPV sync tests using dashd.
//!
//! These tests verify SPV sync scenarios against a dashd instance.

mod helpers;
mod setup;
mod tests_basic;
mod tests_disconnect;
mod tests_fork;
mod tests_header_times;
mod tests_mempool;
mod tests_multi_wallet;
mod tests_node_start;
mod tests_restart;
// SIGSTOP freezes dashd, and Windows has no equivalent.
#[cfg(unix)]
mod tests_stall;
mod tests_transaction;
