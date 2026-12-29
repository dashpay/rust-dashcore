//! What admission did and where its time went: stage A on the submitting threads, the FIFO, and
//! stage B's turns on V with their script checks. Diagnostics only; nothing reads them to decide.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::types::{MempoolAcceptResult, MempoolAcceptResultType};

/// More distinct refusal reasons than Core has; any beyond it count as `other`.
const MAX_REASONS: usize = 256;

#[derive(Debug, Default)]
pub(crate) struct AcceptCounters {
    transactions: AtomicU64,
    packages: AtomicU64,
    direct: AtomicU64,
    valid: AtomicU64,
    tested: AtomicU64,
    refused: Mutex<BTreeMap<String, u64>>,
    stage_a: Nanos,
    queued: Nanos,
    stage_b: Nanos,
    scripts: Nanos,
    script_runs: AtomicU64,
    fanned: AtomicU64,
}

#[derive(Debug, Default)]
struct Nanos(AtomicU64);

impl Nanos {
    fn add(&self, elapsed: Duration) {
        self.0.fetch_add(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX), Relaxed);
    }

    fn get(&self) -> Duration {
        Duration::from_nanos(self.0.load(Relaxed))
    }
}

/// The pool's admission counters since it was built ([`crate::Mempool::accept_stats`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptStats {
    /// Single transactions and packages whose turn ran. A single one whose turn answered is in
    /// `valid`, `tested` or `refused` too, but for a broadcast that the chain or the pool had and a turn that its
    /// caller ended.
    pub transactions: u64,
    pub packages: u64,
    /// The turns, of both, that their submitter handed to V without the worker.
    pub direct: u64,
    /// Admitted, and passed a test accept, of `transactions`.
    pub valid: u64,
    pub tested: u64,
    /// Refused, of `transactions`, by reject reason (a script failure without its error).
    pub refused: BTreeMap<String, u64>,
    /// The stateless checks, on the submitting threads.
    pub stage_a: Duration,
    /// From a request's submission to the start of its turn.
    pub queued: Duration,
    /// The turns, which include `scripts`.
    pub stage_b: Duration,
    /// The policy and consensus script checks, a reorg's re-adds included, and how many of the
    /// `script_runs` ran on the check queue (`fanned`).
    pub scripts: Duration,
    pub script_runs: u64,
    pub fanned: u64,
}

impl AcceptCounters {
    pub(crate) fn stage_a(&self, since: Instant) {
        self.stage_a.add(since.elapsed());
    }

    /// One turn of a `package` or a single transaction, submitted at `submitted` and started at
    /// `started`.
    pub(crate) fn turn(&self, package: bool, submitted: Instant, started: Instant) {
        self.queued.add(started.duration_since(submitted));
        self.stage_b.add(started.elapsed());
        if package {
            &self.packages
        } else {
            &self.transactions
        }
        .fetch_add(1, Relaxed);
    }

    pub(crate) fn direct(&self) {
        self.direct.fetch_add(1, Relaxed);
    }

    pub(crate) fn scripts(&self, since: Instant, fanned: bool) {
        self.scripts.add(since.elapsed());
        self.script_runs.fetch_add(1, Relaxed);
        self.fanned.fetch_add(u64::from(fanned), Relaxed);
    }

    /// A single admission's result. `test_accept`: a valid one did not enter the pool.
    pub(crate) fn result(&self, result: &MempoolAcceptResult, test_accept: bool) {
        let reason = match result.result_type {
            MempoolAcceptResultType::Valid | MempoolAcceptResultType::MempoolEntry => {
                if test_accept {
                    &self.tested
                } else {
                    &self.valid
                }
                .fetch_add(1, Relaxed);
                return;
            }
            MempoolAcceptResultType::Invalid => {
                result.reason.split(" (").next().unwrap_or_default()
            }
            MempoolAcceptResultType::Unavailable => "unavailable",
            MempoolAcceptResultType::DbError => "database error",
        };
        let mut refused = self.refused.lock();
        let reason = if refused.len() < MAX_REASONS || refused.contains_key(reason) {
            reason
        } else {
            "other"
        };
        match refused.get_mut(reason) {
            Some(count) => *count += 1,
            None => _ = refused.insert(reason.to_owned(), 1),
        }
    }

    pub(crate) fn stats(&self) -> AcceptStats {
        AcceptStats {
            transactions: self.transactions.load(Relaxed),
            packages: self.packages.load(Relaxed),
            direct: self.direct.load(Relaxed),
            valid: self.valid.load(Relaxed),
            tested: self.tested.load(Relaxed),
            refused: self.refused.lock().clone(),
            stage_a: self.stage_a.get(),
            queued: self.queued.get(),
            stage_b: self.stage_b.get(),
            scripts: self.scripts.get(),
            script_runs: self.script_runs.load(Relaxed),
            fanned: self.fanned.load(Relaxed),
        }
    }
}

impl AcceptStats {
    /// The `bench` line the pool logs when its admission worker stops.
    pub(crate) fn log(&self) {
        tracing::debug!(target: "bench", "{}", self.line());
    }

    /// node-bench's `parse_mempool_admission` reads it.
    fn line(&self) -> String {
        let ms = |d: Duration| format!("{}.{:02}ms", d.as_millis(), d.as_micros() % 1_000 / 10);
        format!(
            "Mempool admission: {} txs, {} packages, {} valid, {} tested, {} refused, stage A \
             {}, queued {}, stage B {}, scripts {} ({} runs, {} fanned)",
            self.transactions,
            self.packages,
            self.valid,
            self.tested,
            self.refused.values().sum::<u64>(),
            ms(self.stage_a),
            ms(self.queued),
            ms(self.stage_b),
            ms(self.scripts),
            self.script_runs,
            self.fanned
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line node-bench's `test_mempool_admission` parses, word for word.
    #[test]
    fn the_bench_line_is_what_node_bench_parses() {
        let us = Duration::from_micros;
        let counters = AcceptCounters::default();
        counters.stage_a.add(us(504));
        counters.queued.add(us(12_250));
        counters.stage_b.add(us(9_000));
        counters.scripts.add(us(7_759));
        let stats = AcceptStats {
            transactions: 10,
            packages: 1,
            valid: 7,
            tested: 1,
            refused: [("bad-txns".to_owned(), 1), ("other".to_owned(), 1)].into(),
            script_runs: 18,
            fanned: 4,
            ..counters.stats()
        };
        assert_eq!(
            stats.line(),
            "Mempool admission: 10 txs, 1 packages, 7 valid, 1 tested, 2 refused, stage A 0.50ms, \
             queued 12.25ms, stage B 9.00ms, scripts 7.75ms (18 runs, 4 fanned)"
        );
    }
}
