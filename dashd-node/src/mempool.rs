//! The node's mempool (Core's `NodeContext::mempool`): one pool, built at step 7 before the
//! chainstate loads, which V's tip steps run through, whose admission worker attaches once V's
//! evo state is and detaches once V stops, and which loads and dumps the network's `mempool.dat`.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dash_args::paths::file_sync_result;
use dash_clock::Clock;
use dash_consensus::primitives::{CoreSerialize, TxHash, decode_tx_exact};
use dash_coreimport::netstate::{FormatError, LoadError, mempool, read_file_capped};
use dashd_chainstate::chain::ValidationSignals;
use dashd_mempool::api::MempoolHandle;
use dashd_mempool::fee::fmt_g;
use dashd_mempool::options::MemPoolOptions;
use dashd_mempool::types::MempoolAcceptResultType;
use dashd_mempool::{CallerCatches, Mempool};

use crate::datadir::sys_error_string;
use crate::logging::Logger;
use crate::shutdown::ShutdownState;

/// The node's one pool, beside `CTxMemPool::m_load_tried`.
pub struct NodeMempool {
    pool: Arc<Mempool>,
    load_tried: AtomicBool,
}

impl NodeMempool {
    /// `node.mempool = std::make_unique<CTxMemPool>(mempool_opts)` on V's signals queue, so the
    /// pool's off-V removals (InstantSend's) are queued with V's own events, and on the node
    /// clock (`GetTime()`, mockable), which its expiry and rolling fee read.
    // Core: init.cpp:2035-2037 at v24.0.0
    pub fn new(
        options: MemPoolOptions,
        signals: ValidationSignals,
        clock: Arc<dyn Clock>,
    ) -> NodeMempool {
        let pool = Mempool::with_signals(options, signals);
        pool.set_clock(clock);
        NodeMempool {
            pool: Arc::new(pool),
            load_tried: AtomicBool::new(false),
        }
    }

    /// The pool itself. Never call `prioritise` on it from V: it waits behind the queued
    /// admissions, which wait on V. Core v24.0.0 `src/node/context.h:83`, `NodeContext::mempool`.
    pub fn pool(&self) -> &Arc<Mempool> {
        &self.pool
    }

    /// The pool as its consumers take it (P2P's attach, RPC), under the same rule as
    /// [`pool`](Self::pool). Core v24.0.0 `src/node/context.h:83`, `NodeContext::mempool`.
    pub fn handle(&self) -> Arc<dyn MempoolHandle> {
        Arc::clone(&self.pool) as _
    }

    /// [`handle`](Self::handle) for P2P's admissions and the RPC's, whose own catch takes a
    /// failed InstantSend read's throw (BL-1026).
    pub fn caller_catches(&self) -> Arc<dyn MempoolHandle> {
        Arc::new(CallerCatches(Arc::clone(&self.pool)))
    }

    /// `GetLoadTried()`: the import reached `LoadMempool` with no shutdown requested, which
    /// `getmempoolinfo`'s `loaded` reports. Core v24.0.0 `src/txmempool.cpp:2166-2170`,
    /// `src/rpc/mempool.cpp:664`.
    pub fn load_tried(&self) -> bool {
        self.load_tried.load(Ordering::SeqCst)
    }

    /// `SetLoadTried(!ShutdownRequested())` after the import thread attempts the load.
    // Core: validation.cpp:4995-5000, txmempool.cpp:2172-2176 at v24.0.0
    pub(crate) fn set_load_tried(&self, tried: bool) {
        self.load_tried.store(tried, Ordering::SeqCst);
    }

    /// Runs on loadblk, after its ABC reply and outside V, so queued admissions can wait.
    // Core: v24.0.2 src/kernel/mempool_persist.cpp:40-132
    pub(crate) fn load(&self, path: &Path, shutdown: &ShutdownState, logger: &Logger) {
        let deserialize_error = |error: &dyn std::fmt::Display| {
            logger.log_printf(&format!(
                "Failed to deserialize mempool data on disk: {error}. Continuing anyway.\n"
            ));
        };
        let cutoff = {
            let state = self.pool.read();
            state.now().wrapping_sub(state.options().expiry_secs)
        };
        let bytes = match read_file_capped(path, mempool::MAX_MEMPOOL_DAT_SIZE, "mempool.dat") {
            Ok(bytes) => bytes,
            Err(LoadError::Io {
                ..
            }) => {
                logger.log_printf("Failed to open mempool file from disk. Continuing anyway.\n");
                return;
            }
            Err(LoadError::Format(error)) => return deserialize_error(&error),
        };
        let loaded = match mempool::load(&bytes) {
            Ok(loaded) => loaded,
            Err(FormatError::UnsupportedVersion {
                ..
            }) => return,
            Err(error) => return deserialize_error(&error),
        };
        let total = loaded.count;
        logger.log_printf(&format!("Loading {total} mempool transactions from disk...\n"));
        let (mut succeeded, mut failed, mut expired, mut already) = (0, 0, 0, 0);
        let mut last_tenth = 0;
        let mut records = loaded.dump.txs.into_iter();
        let catches = CallerCatches(Arc::clone(&self.pool));
        for tried in 0..total {
            let percent = (100.0 * tried as f64 / total as f64) as u32;
            if percent / 10 > last_tenth {
                last_tenth = percent / 10;
                logger.log_printf(&format!("Progress loading mempool transactions from disk: {percent}% (tried {tried}, {} remaining)\n", total - tried));
            }
            let Some(record) = records.next() else {
                break;
            };
            let tx = match decode_tx_exact(record.raw) {
                Ok(tx) => Arc::new(tx.into_value()),
                Err(error) => return deserialize_error(&error),
            };
            let id = tx.txid();
            if record.fee_delta != 0 {
                self.pool.prioritise(&id, record.fee_delta);
            }
            if record.time <= cutoff {
                expired += 1;
            } else {
                match catches.accept_at(tx, record.time) {
                    Ok(r) if r.result_type == MempoolAcceptResultType::Valid => succeeded += 1,
                    Ok(r)
                        if matches!(
                            r.result_type,
                            MempoolAcceptResultType::Unavailable | MempoolAcceptResultType::DbError
                        ) =>
                    {
                        return deserialize_error(&r.reason);
                    }
                    Err(_) if shutdown.shutdown_requested() => return,
                    Err(error) => return deserialize_error(&error),
                    _ if self.pool.read().exists(&id) => already += 1,
                    _ => failed += 1,
                }
            }
            if shutdown.shutdown_requested() {
                return;
            }
        }
        for (id, delta) in loaded.dump.deltas {
            self.pool.prioritise(&TxHash::from(id), delta);
        }
        let waiting = loaded.dump.unbroadcast.len();
        for id in loaded.dump.unbroadcast {
            self.pool.add_unbroadcast_tx(TxHash::from(id));
        }
        if let mempool::Outcome::Stopped {
            error,
            ..
        } = loaded.outcome
        {
            return deserialize_error(&error);
        }
        logger.log_printf(&format!("Imported mempool transactions from disk: {succeeded} succeeded, {failed} failed, {expired} expired, {already} already there, {waiting} waiting for initial broadcast\n"));
    }

    /// Writes one coherent pool snapshot and replaces the previous dump after the file sync.
    // Core: v24.0.2 src/kernel/mempool_persist.cpp:135-196
    pub(crate) fn dump(&self, path: &Path, logger: &Logger) -> bool {
        self.dump_within(path, logger, mempool::MAX_MEMPOOL_DAT_SIZE, File::sync_all)
    }

    /// [`dump`](Self::dump), refusing a file larger than `limit`: the load reads no more, so the
    /// previous dump is kept.
    /// The supplied sync runs on the flushed temporary file before the rename.
    pub(crate) fn dump_within(
        &self,
        path: &Path,
        logger: &Logger,
        limit: usize,
        sync: fn(&File) -> io::Result<()>,
    ) -> bool {
        static DUMP_MUTEX: Mutex<()> = Mutex::new(());
        let start = Instant::now();
        let _guard = DUMP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (info, mut deltas, unbroadcast) = {
            let state = self.pool.read();
            (state.info_all(), state.deltas().clone(), state.get_unbroadcast_txs())
        };
        let mid = Instant::now();
        let mut temp = path.as_os_str().to_owned();
        temp.push(".new");
        // Core: v24.0.2 src/kernel/mempool_persist.cpp:158-161
        let Ok(file) = File::create(&temp) else {
            return false;
        };
        let result = (|| -> io::Result<()> {
            let mut out = BufWriter::new(file);
            for entry in &info {
                deltas.remove(&entry.tx.txid());
            }
            let records = info.into_iter().map(|e| (e.tx.core_serialize(), e.time, e.fee_delta));
            let deltas = deltas.into_iter().map(|(id, delta)| (*id.as_bytes(), delta));
            mempool::write_records(&mut out, records, deltas)?;
            logger.log_printf(&format!(
                "Writing {} unbroadcast transactions to disk.\n",
                unbroadcast.len()
            ));
            mempool::write_unbroadcast(&mut out, unbroadcast.into_iter().map(|id| *id.as_bytes()))?;
            // Core: v24.0.2 src/util/fs_helpers.cpp:124-127
            if let Err(error) = out.flush() {
                logger.log_printf(&format!("fflush failed: {}\n", sys_error_string(&error)));
                return Err(io::Error::other("FileCommit failed"));
            }
            let size = out.get_ref().metadata()?.len();
            if size > limit as u64 {
                return Err(io::Error::other(format!(
                    "{size} bytes, more than the {limit} the load reads"
                )));
            }
            // Core: v24.0.2 src/util/fs_helpers.cpp:129-148
            // Core: v24.0.2 src/kernel/mempool_persist.cpp:181-182
            if let Err(error) = file_sync_result(sync(out.get_ref())) {
                let operation = if cfg!(windows) {
                    "FlushFileBuffers"
                } else if cfg!(target_vendor = "apple") {
                    "fcntl F_FULLFSYNC"
                } else if cfg!(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "freebsd",
                    target_os = "netbsd",
                    target_os = "solaris",
                    target_os = "illumos",
                    target_os = "aix"
                )) {
                    "fdatasync"
                } else {
                    "fsync"
                };
                logger.log_printf(&format!("{operation} failed: {}\n", sys_error_string(&error)));
                return Err(io::Error::other("FileCommit failed"));
            }
            drop(out);
            // Core: v24.0.2 src/kernel/mempool_persist.cpp:184-186,192-194
            fs::rename(temp, path).map_err(|_| io::Error::other("Rename failed"))
        })();
        if let Err(error) = result {
            logger.log_printf(&format!("Failed to dump mempool: {error}. Continuing anyway.\n"));
            return false;
        }
        logger.log_printf(&format!(
            "Dumped mempool: {}s to copy, {}s to dump\n",
            fmt_g((mid - start).as_secs_f64()),
            fmt_g(mid.elapsed().as_secs_f64())
        ));
        true
    }
}
