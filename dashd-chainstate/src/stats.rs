//! Core's statsd metrics (`-statshost`). A metric is a TRACE event of the target `stats`: the
//! message is Core's key, and the field `count`, `gauge` or `timing` holds the value and gives the
//! statsd type. A `rate` below 1 sends the metric only at times. The node's subscriber sends them
//! (`dashd_node::stats`); without `-statshost` it refuses them, and the event's fields are not
//! computed.

use std::time::Instant;

use dash_consensus::header::HeaderParams;
use dash_consensus::{Block, BlockValidationError};

/// Whole milliseconds since `start`, for a `timing`.
pub fn millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Whole microseconds since `start`, for a `timing`.
pub fn micros(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// `CheckBlock` with its `CheckBlock_us`.
// Core: v24.0.7 src/validation.cpp:4397-4462
pub(crate) fn check_block(
    block: &Block,
    params: &HeaderParams,
    pow: bool,
    merkle: bool,
) -> Result<(), BlockValidationError> {
    let start = Instant::now();
    dash_consensus::block::check_block(block, params, pow, merkle)?;
    tracing::trace!(target: "stats", timing = micros(start), "CheckBlock_us");
    Ok(())
}

/// The `blocks.tip.*` gauges: the block a step connected or disconnected, and the new tip's
/// height.
// Core: v24.0.7 src/validation.cpp:3360-3369, :3521-3532
pub(crate) fn tip(block: &Block, height: u32) {
    if !tracing::event_enabled!(target: "stats", tracing::Level::TRACE) {
        return;
    }
    let sigops: u64 = block.txs().iter().map(|tx| u64::from(tx.legacy_sigop_count())).sum();
    tracing::trace!(target: "stats", gauge = block.size(), "blocks.tip.SizeBytes");
    tracing::trace!(target: "stats", gauge = height, "blocks.tip.Height");
    tracing::trace!(target: "stats", gauge = block.header().version(), "blocks.tip.Version");
    tracing::trace!(target: "stats", gauge = block.txs().len(), "blocks.tip.NumTransactions");
    tracing::trace!(target: "stats", gauge = sigops, "blocks.tip.SigOps");
}
