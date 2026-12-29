//! Mempool options, acceptance types and InstantSend interfaces for the Dash node.
//!
//! Float arithmetic is denied outside three sites: the [`fee`] module, `policy::dust::get_fee`
//! and `PoolState::min_fee`.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod accept;
pub mod api;
mod compact;
mod counters;
pub mod events;
#[allow(clippy::float_arithmetic)]
pub mod fee;
mod handle;
pub mod is;
mod is_impl;
pub mod options;
pub mod policy;
pub mod pool;
pub mod reorg;
pub mod sink;
#[cfg(feature = "test-support")]
pub mod testkit;
pub mod types;

pub use counters::AcceptStats;
pub use handle::CallerCatches;
#[cfg(feature = "test-support")]
pub use handle::last_ticket;
pub use pool::Mempool;
pub use sink::PoolSink;
