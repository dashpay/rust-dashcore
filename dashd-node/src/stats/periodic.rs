//! Core's `PeriodicStats` (`init.cpp`): the gauges a `-statsperiod` timer sends.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dash_args::{ArgsManager, RuntimeError};
use dash_chain::ChainReader;
use dash_consensus::BlockId;
use dash_consensus::coins::stats::CoinStatsHashType;
use dash_consensus::fp::Difficulty;
use dash_consensus::subsidy::COIN;
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_chainstate::chain::{ChainHandle, ChainQuery, FlushStateMode};
use dashd_chainstate::coins::{BlockRef, CoinLayerOps as _, CoinsCache, CoinsStatsError};
use dashd_indexes::CoinStatsReader as _;
use dashd_locks::is::manager::IsManager;

use crate::chainstate::Engine;
use crate::indexes::CoinStatsHandle;
use crate::mempool::NodeMempool;
use crate::scheduler::Scheduler;
use crate::shutdown::ShutdownState;

const DEFAULT_STATSD_PERIOD: i64 = 60;
const MIN_STATSD_PERIOD: i64 = 5;
const MAX_STATSD_PERIOD: i64 = 60 * 60;

/// The blocks `network.hashesPerSecond` is taken over, below the tip.
const HASH_RATE_BLOCKS: usize = 120;

/// What the timer reads.
pub(crate) struct PeriodicStats {
    pub chain: ChainHandle,
    pub coins: Arc<Mutex<CoinsCache<Engine>>>,
    pub coinstats: Option<CoinStatsHandle>,
    pub mempool: Arc<NodeMempool>,
    pub isman: Option<Arc<IsManager>>,
    pub shutdown: Arc<ShutdownState>,
}

/// `utxoset.*`, and the block it is for.
struct UtxoSet {
    tip: BlockId,
    transactions: u64,
    outputs: u64,
    disk_size: u64,
    height: u32,
    total_amount: Option<i64>,
}

/// A block's gauges.
struct Tip {
    hash_rate: f64,
    difficulty: f64,
    cached_coins: usize,
    chain_tx: u32,
}

impl Tip {
    fn send(&self) {
        if self.hash_rate > 0.0 {
            let rate = self.hash_rate;
            tracing::trace!(target: "stats", gauge = rate, "network.hashesPerSecond");
            tracing::trace!(target: "stats", gauge = rate / 1e12, "network.terahashesPerSecond");
            tracing::trace!(target: "stats", gauge = rate / 1e15, "network.petahashesPerSecond");
            tracing::trace!(target: "stats", gauge = rate / 1e18, "network.exahashesPerSecond");
        }
        tracing::trace!(target: "stats", gauge = self.difficulty, "network.difficulty");
        tracing::trace!(target: "stats", gauge = self.cached_coins, "transactions.txCacheSize");
        tracing::trace!(target: "stats", gauge = self.chain_tx, "transactions.totalTransactions");
    }
}

impl PeriodicStats {
    /// Runs every `-statsperiod` seconds, from 5 s to 1 h.
    // Core: v24.0.7 src/init.cpp:2381-2384
    pub fn schedule(self, args: &ArgsManager, scheduler: &Scheduler) -> Result<(), RuntimeError> {
        // Core's `(int)` cast, then its bounds.
        let period = args.get_int_arg("-statsperiod", DEFAULT_STATSD_PERIOD)? as i32;
        let period = i64::from(period).clamp(MIN_STATSD_PERIOD, MAX_STATSD_PERIOD);
        scheduler.schedule_every(move || self.run(), Duration::from_secs(period.unsigned_abs()));
        Ok(())
    }

    // Core: v24.0.7 src/init.cpp:927-989 PeriodicStats
    fn run(&self) {
        let has_tip = self.chain.query(|q| q.chain.private_tip().is_some());
        if !has_tip.recv().unwrap_or(false) || self.shutdown.shutdown_requested() {
            return;
        }
        // Core holds `cs_main` for all of this, so one block's gauges go together. The chain moves
        // on here while the coins are read.
        let set = self.utxo_set();
        let at = set.as_ref().ok().and_then(|set| Some(set.as_ref()?.tip));
        match set {
            Ok(Some(set)) => {
                tracing::trace!(target: "stats", gauge = set.transactions, "utxoset.tx");
                tracing::trace!(target: "stats", gauge = set.outputs, "utxoset.txOutputs");
                tracing::trace!(target: "stats", gauge = set.disk_size, "utxoset.dbSizeBytes");
                tracing::trace!(target: "stats", gauge = set.height, "utxoset.blockHeight");
                if let Some(amount) = set.total_amount {
                    // Core's gauge takes whole DASH.
                    let whole = amount / COIN;
                    tracing::trace!(target: "stats", gauge = whole, "utxoset.totalAmount");
                }
            }
            Ok(None) => tracing::info!("PeriodicStats: GetUTXOStats failed"),
            Err(Interrupted) => return,
        }
        let coins = Arc::clone(&self.coins);
        if let Ok(Some(tip)) = self.chain.query(move |q| tip_gauges(q, at, &coins)).recv() {
            tip.send();
        }
        self.mempool_gauges();
    }

    fn mempool_gauges(&self) {
        let (size, bytes, usage, min_fee) = {
            let _order = LockOrderGuard::enter(LockRank::Mempool);
            let pool = self.mempool.pool().read();
            (pool.size(), pool.total_vsize(), pool.dynamic_memory_usage(), pool.get_min_fee())
        };
        tracing::trace!(target: "stats", gauge = size, "transactions.mempool.totalTransactions");
        tracing::trace!(target: "stats", gauge = bytes, "transactions.mempool.totalTxBytes");
        tracing::trace!(target: "stats", gauge = usage, "transactions.mempool.memoryUsageBytes");
        tracing::trace!(target: "stats", gauge = min_fee, "transactions.mempool.minFeePerKb");
        if let Some(locks) = self.isman.as_ref().and_then(|m| m.instant_send_lock_count().ok()) {
            tracing::trace!(
                target: "stats",
                gauge = locks,
                "transactions.mempool.lockedTransactions"
            );
        }
    }

    /// Core's `ForceFlushStateToDisk`, then `GetUTXOStats` without a hash: the coinstats index's
    /// row for the tip, or without the index a scan of the coins, which a shutdown interrupts.
    /// `None` is Core's failure.
    // Core: v24.0.7 src/rpc/blockchain.cpp:1142-1163
    fn utxo_set(&self) -> Result<Option<UtxoSet>, Interrupted> {
        if let Some(index) = &self.coinstats {
            let flushed = self.chain.flush(FlushStateMode::Always).recv();
            let tip = self.chain.query(|q| {
                let (tip, _) = q.chain.private_tip()?;
                let entry = q.chain.reader().entry(tip.id)?;
                Some(BlockRef {
                    id: tip.id,
                    hash: entry.hash,
                    height: entry.height,
                })
            });
            let (Ok(_), Ok(Some(tip))) = (flushed, tip.recv()) else {
                return Err(Interrupted);
            };
            // Core leaves the transaction count and the size at 0 here.
            return Ok(index.look_up_stats(&tip).ok().flatten().map(|row| UtxoSet {
                tip: tip.id,
                transactions: 0,
                outputs: row.txouts,
                disk_size: 0,
                height: tip.height,
                total_amount: Some(row.total_amount),
            }));
        }
        let shutdown = Arc::clone(&self.shutdown);
        let interrupted = Arc::new(move || shutdown.shutdown_requested());
        let job = self.chain.coins_stats(CoinStatsHashType::None, interrupted, None).recv();
        let Some(job) = job.map_err(|_| Interrupted)? else {
            return Ok(None);
        };
        let set = match job.wait() {
            Ok(set) => set,
            Err(CoinsStatsError::Interrupted) => return Err(Interrupted),
            Err(_) => return Ok(None),
        };
        let reader = self.chain.reader();
        let tip = reader.lookup(&set.best_block).and_then(|id| Some((id, reader.entry(id)?)));
        Ok(tip.map(|(tip, entry)| UtxoSet {
            tip,
            transactions: set.stats.transactions,
            outputs: set.stats.txouts,
            disk_size: set.disk_size,
            height: entry.height,
            total_amount: set.stats.total_amount,
        }))
    }
}

/// The node is stopping: nothing more is sent.
struct Interrupted;

/// The gauges of the block `at`, or of the tip.
fn tip_gauges(
    q: &ChainQuery<'_>,
    at: Option<BlockId>,
    coins: &Mutex<CoinsCache<Engine>>,
) -> Option<Tip> {
    let reader = q.chain.reader();
    let tip = match at {
        Some(id) => id,
        None => q.chain.private_tip()?.0.id,
    };
    Some(Tip {
        hash_rate: hash_rate(&reader, tip)?,
        difficulty: f64::from_bits(
            Difficulty::from_bits(reader.entry(tip)?.header.bits()).to_bits(),
        ),
        // Every holder of the cell locks it on V's thread, so it is free in a V turn.
        cached_coins: coins.try_lock().ok()?.active().len(),
        chain_tx: q.idx.n_chain_tx(tip),
    })
}

/// The work of up to [`HASH_RATE_BLOCKS`] blocks up to `tip` over the time they span; 0 when
/// their times are equal.
// Core: v24.0.7 src/init.cpp:950-967
fn hash_rate(reader: &ChainReader, tip: BlockId) -> Option<f64> {
    let last = reader.entry(tip)?;
    let mut first = last;
    let (mut min, mut max) = (last.header.time(), last.header.time());
    for _ in 0..HASH_RATE_BLOCKS {
        let Some(prev) = first.prev else {
            break;
        };
        first = reader.entry(prev)?;
        min = min.min(first.header.time());
        max = max.max(first.header.time());
    }
    if min == max {
        return Some(0.0);
    }
    Some((last.chain_work - first.chain_work).to_f64() / f64::from(max - min))
}
