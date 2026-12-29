//! `-debug=bench`: the time each step of `ConnectBlock`, `ConnectTip` and `DisconnectTip` takes, in
//! Core's lines. The evo steps inside `ProcessSpecialTxsInBlock` log theirs in `evo::node`.
//!
//! The lines time V's thread, and some of a block's work is elsewhere than in Core:
//! - A block from the read-ahead (CH4-4) was read, and passed `CheckBlock`, on the reader's thread.
//!   `Load block from disk` and `Sanity checks` leave that out, and so do `Connect total` and
//!   `Connect block`.
//! - The evo writes a block's special transactions make are applied once `ConnectBlock` has
//!   returned (CH3a D33). They are in `Connect total`, as in Core, but in no line inside it.
//! - `BlockChecked` comes after the coins' commit: `Connect total` leaves it out.
//! - A flush runs after `SetTip` (§7.1, D3), and W's thread writes it. `Writing chainstate` is V's
//!   part: the decision, the freeze and any wait for W.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Core's `num_blocks_total`: the `ConnectBlock` calls that found the coins and the evo database at
/// the block's parent.
static BLOCKS: AtomicU64 = AtomicU64::new(0);

/// Counts one more block, after which the lines' averages divide by it.
// Core: v24.0.7 src/validation.cpp:2560
pub(crate) fn count_block() {
    BLOCKS.fetch_add(1, Ordering::Relaxed);
}

/// A step: its line's start, and the time it has taken in this process, one of Core's static
/// `time_*`.
pub(crate) struct Step {
    name: &'static str,
    nanos: AtomicU64,
}

const fn step(name: &'static str) -> Step {
    Step {
        name,
        nanos: AtomicU64::new(0),
    }
}

// Core: v24.0.7 src/validation.cpp:2603-2937, in the order the lines come
pub(crate) static SANITY: Step = step("    - Sanity checks");
pub(crate) static FORKS: Step = step("    - Fork checks");
pub(crate) static SPECIAL_TXS: Step = step("      - ProcessSpecialTxsInBlock");
static CONNECT_TXS: Step = step("      - Connect");
static VERIFY: Step = step("    - Verify");
pub(crate) static IS_FILTER: Step = step("      - IS filter");
pub(crate) static SUBSIDY: Step = step("      - GetBlockSubsidy");
pub(crate) static VALUE_VALID: Step = step("      - IsBlockValueValid");
pub(crate) static PAYEE_VALID: Step = step("      - IsBlockPayeeValid");
pub(crate) static DASH_SPECIFIC: Step = step("    - Dash specific");
pub(crate) static UNDO: Step = step("    - Write undo data");
pub(crate) static INDEX: Step = step("      - Index writing");
// Core: v24.0.7 src/validation.cpp:3471-3519
pub(crate) static CONNECT_TOTAL: Step = step("  - Connect total");
pub(crate) static FLUSH: Step = step("  - Flush");
pub(crate) static CHAINSTATE: Step = step("  - Writing chainstate");
pub(crate) static POSTPROCESS: Step = step("  - Connect postprocess");
pub(crate) static CONNECT_BLOCK: Step = step("- Connect block");

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// `time` over `n`, and 0 for none.
fn per(time: f64, n: usize) -> f64 {
    if n == 0 {
        0.0
    } else {
        time / n as f64
    }
}

impl Step {
    /// Adds `took`: the time the step has taken so far, in seconds and in milliseconds per block.
    fn add(&self, took: Duration) -> (f64, f64) {
        let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        let nanos = self.nanos.fetch_add(took, Ordering::Relaxed).wrapping_add(took);
        let total = Duration::from_nanos(nanos);
        let blocks = BLOCKS.load(Ordering::Relaxed).max(1);
        (total.as_secs_f64(), ms(total) / blocks as f64)
    }

    /// The step ran from `start` until now: its line. Returns now, the next step's start.
    pub(crate) fn done(&self, start: Instant) -> Instant {
        let now = Instant::now();
        self.took(now - start);
        now
    }

    /// The step took `took`: its line.
    pub(crate) fn took(&self, took: Duration) {
        let (total, per_block) = self.add(took);
        tracing::debug!(
            target: "bench",
            "{}: {:.2}ms [{total:.2}s ({per_block:.2}ms/blk)]",
            self.name,
            ms(took)
        );
    }
}

/// `ConnectBlock`'s transactions are connected, which began at `start`: `txs` of them, with `txins`
/// inputs besides the coinbase's.
// Core: v24.0.7 src/validation.cpp:2800-2804
pub(crate) fn connected_txs(start: Instant, txs: usize, txins: usize) {
    let took = start.elapsed();
    let (total, per_block) = CONNECT_TXS.add(took);
    let took = ms(took);
    tracing::debug!(
        target: "bench",
        "{} {txs} transactions: {took:.2}ms ({:.3}ms/tx, {:.3}ms/txin) [{total:.2}s \
         ({per_block:.2}ms/blk)]",
        CONNECT_TXS.name,
        per(took, txs),
        per(took, txins)
    );
}

/// The queued script checks have ended too. Returns now.
// Core: v24.0.7 src/validation.cpp:2812-2816
pub(crate) fn verified_txins(start: Instant, txins: usize) -> Instant {
    let now = Instant::now();
    let took = now - start;
    let (total, per_block) = VERIFY.add(took);
    let took = ms(took);
    tracing::debug!(
        target: "bench",
        "{} {txins} txins: {took:.2}ms ({:.3}ms/txin) [{total:.2}s ({per_block:.2}ms/blk)]",
        VERIFY.name,
        per(took, txins)
    );
    now
}

/// `ConnectTip` has its block.
// Core: v24.0.7 src/validation.cpp:3454
pub(crate) fn loaded(start: Instant) {
    tracing::debug!(target: "bench", "  - Load block from disk: {:.2}ms", ms(start.elapsed()));
}

/// `DisconnectTip` has undone its block and written that to the coins.
// Core: v24.0.7 src/validation.cpp:3318
pub(crate) fn disconnected(start: Instant) {
    tracing::debug!(target: "bench", "- Disconnect block: {:.2}ms", ms(start.elapsed()));
}
