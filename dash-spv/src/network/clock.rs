//! Tokio's clock.

use dash_clock::{Clock, NodeSeconds, SystemClock};
use tokio::time::Instant;

/// Tokio's clock as the request ledger's steady clock, so a paused test clock drives it.
pub(crate) struct TokioClock;

impl Clock for TokioClock {
    fn node_now(&self) -> NodeSeconds {
        SystemClock.node_now()
    }

    fn steady(&self) -> std::time::Instant {
        Instant::now().into_std()
    }
}
