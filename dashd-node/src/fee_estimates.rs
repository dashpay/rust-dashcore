//! The node's fee estimator (Core's `NodeContext::fee_estimator`): built at step 6 unless the
//! node ignores incoming transactions, read from the network's `fee_estimates.dat` as Core's
//! constructor does, written back every hour and at shutdown.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dash_args::ArgsManager;
use dash_coreimport::netstate::fee_estimates::{
    self, CORE_CLIENT_VERSION, ConfirmStats, FeeEstimates, MAX_FEE_ESTIMATES_SIZE,
    MIN_VERSION_REQUIRED,
};
use dash_coreimport::netstate::read_file_capped;
use dash_params::{ChainSetup, Network};
use dashd_mempool::fee::{FeeEstimator, PersistedEstimates, PersistedHorizon};

use crate::error::InitFailure;
use crate::init::consts::DEFAULT_BLOCKSONLY;
use crate::logging::Logger;
use crate::scheduler::Scheduler;

/// The estimates file in the network directory (`FeeestPath`).
pub const FEE_ESTIMATES_FILENAME: &str = "fee_estimates.dat";
/// Core's `MAX_FILE_AGE`: an older file is not read without `-acceptstalefeeestimates`.
const MAX_FILE_AGE_HOURS: u64 = 60;
/// Core's `FEE_FLUSH_INTERVAL`.
pub const FEE_FLUSH_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The estimator with the file it reads and writes.
pub struct NodeFeeEstimator {
    estimator: Arc<FeeEstimator>,
    path: PathBuf,
    logger: Arc<Logger>,
}

impl NodeFeeEstimator {
    /// Step 6's `node.fee_estimator`: none when the node ignores incoming transactions
    /// (`-blocksonly`), else the estimator read from `fee_estimates.dat`, flushed every hour on
    /// `scheduler`.
    ///
    /// # Errors
    ///
    /// `-acceptstalefeeestimates` off regtest is Core's `InitError`; an unreadable argument is
    /// its exception.
    // Core: init.cpp:1712-1725 at v24.0.2
    pub fn init(
        args: &ArgsManager,
        chain: &ChainSetup,
        logger: &Arc<Logger>,
        scheduler: &Scheduler,
    ) -> Result<Option<Arc<NodeFeeEstimator>>, InitFailure> {
        if args.get_bool_arg("-blocksonly", DEFAULT_BLOCKSONLY)? {
            return Ok(None);
        }
        let read_stale = args.get_bool_arg("-acceptstalefeeestimates", false)?;
        if read_stale && chain.network != Network::Regtest {
            return Err(InitFailure::Error(format!(
                "acceptstalefeeestimates is not supported on {} chain.",
                chain.network.network_id()
            )));
        }
        let path = args.get_data_dir_net()?.join(FEE_ESTIMATES_FILENAME);
        let node = Arc::new(NodeFeeEstimator::load(path, read_stale, Arc::clone(logger)));
        let flusher = Arc::clone(&node);
        scheduler.schedule_every(move || flusher.flush_fee_estimates(), FEE_FLUSH_INTERVAL);
        Ok(Some(node))
    }

    /// `CBlockPolicyEstimator(path, read_stale_estimates)`: Core's buckets, then the file's
    /// state when it exists, is recent enough (or `read_stale`) and reads.
    // Core: policy/fees.cpp:544-578 at v24.0.2
    pub fn load(path: PathBuf, read_stale: bool, logger: Arc<Logger>) -> NodeFeeEstimator {
        let read = load_file(&path, read_stale, &logger);
        NodeFeeEstimator {
            estimator: Arc::new(read.unwrap_or_default()),
            path,
            logger,
        }
    }

    /// The estimator the pool feeds and the RPCs read.
    pub fn estimator(&self) -> &Arc<FeeEstimator> {
        &self.estimator
    }

    /// `Flush`: every tracked transaction is recorded as unconfirmed, then the file is written.
    // Core: policy/fees.cpp:930-933 at v24.0.2
    pub fn flush(&self) {
        self.estimator.flush_unconfirmed();
        self.flush_fee_estimates();
    }

    /// `FlushFeeEstimates`: the state goes to a temporary file in the same directory, which then
    /// replaces `fee_estimates.dat`.
    // Core: policy/fees.cpp:935-943 at v24.0.2
    pub fn flush_fee_estimates(&self) {
        let state = self.estimator.export(crate::CLIENT_VERSION as i32);
        let mut temp = self.path.as_os_str().to_owned();
        temp.push(".new");
        let written = File::create(&temp).ok().is_some_and(|mut file| {
            let wrote = file.write_all(&fee_estimates::serialize(&to_file(state))).is_ok();
            if !wrote {
                self.logger.log_printf("CBlockPolicyEstimator::Write(): unable to write policy estimator data (non-fatal)\n");
            }
            wrote
        });
        if !written || fs::rename(&temp, &self.path).is_err() {
            let _ = fs::remove_file(&temp);
            self.logger.log_printf(&format!(
                "Failed to write fee estimates to {}. Continue anyway.\n",
                self.path.display()
            ));
        } else {
            let name = self.path.file_name().unwrap_or_default().to_string_lossy();
            self.logger.log_printf(&format!("Flushed fee estimates to {name}.\n"));
        }
    }
}

/// The constructor's file steps and `Read`: the estimator the file fills, or `None` to keep
/// Core's defaults.
// Core: policy/fees.cpp:562-577, :970-1030 at v24.0.2
fn load_file(path: &Path, read_stale: bool, logger: &Logger) -> Option<FeeEstimator> {
    let Ok(file) = File::open(path) else {
        logger.log_printf(&format!("{} is not found. Continue anyway.\n", path.display()));
        return None;
    };
    let modified = file.metadata().and_then(|m| m.modified()).ok()?;
    let age = SystemTime::now().duration_since(modified).map_or(0, |d| d.as_secs() / 3600);
    if age > MAX_FILE_AGE_HOURS && !read_stale {
        logger.log_printf(&format!("Fee estimation file {} too old (age={age} > {MAX_FILE_AGE_HOURS} hours) and will not be used to avoid serving stale estimates.\n", path.display()));
        return None;
    }
    let read = read(path, logger);
    if matches!(read, Err(())) {
        logger.log_printf(&format!(
            "Failed to read fee estimates from {}. Continue anyway.\n",
            path.display()
        ));
    }
    read.ok().flatten()
}

/// `Read`: `Ok(None)` for a file older than 0.14.1's format, which Core ignores.
// Core: policy/fees.cpp:970-1030 at v24.0.2
fn read(path: &Path, logger: &Logger) -> Result<Option<FeeEstimator>, ()> {
    let unable = |e: &dyn std::fmt::Display| {
        logger.log_printf(&format!(
            "CBlockPolicyEstimator::Read(): unable to read policy estimator data (non-fatal): {e}\n"
        ));
    };
    let bytes = read_file_capped(path, MAX_FEE_ESTIMATES_SIZE, FEE_ESTIMATES_FILENAME)
        .map_err(|e| unable(&e))?;
    let (required, _) = fee_estimates::versions(&bytes).map_err(|e| unable(&e))?;
    if required > CORE_CLIENT_VERSION {
        unable(&format!("up-version ({required}) fee estimate file"));
        return Err(());
    }
    if required < MIN_VERSION_REQUIRED {
        if bytes.len() < 12 {
            unable(&"end of file");
            return Err(());
        }
        logger.log_printf(&format!(
            "Read: incompatible old fee estimation data (non-fatal). Version: {required}\n"
        ));
        return Ok(None);
    }
    let file = fee_estimates::parse(&bytes).map_err(|e| unable(&e))?;
    FeeEstimator::from_persisted(&from_file(file)).map(Some).map_err(|e| unable(&e))
}

fn from_file(f: FeeEstimates) -> PersistedEstimates {
    let horizon = |s: ConfirmStats| PersistedHorizon {
        decay: s.decay,
        scale: s.scale,
        feerate_avg: s.feerate_avg,
        tx_ct_avg: s.tx_ct_avg,
        conf_avg: s.conf_avg,
        fail_avg: s.fail_avg,
    };
    PersistedEstimates {
        version_required: f.version_required,
        version_that_wrote: f.version_that_wrote,
        best_seen_height: f.best_seen_height,
        historical_first: f.historical_first,
        historical_best: f.historical_best,
        buckets: f.buckets,
        horizons: [horizon(f.medium), horizon(f.short), horizon(f.long)],
    }
}

fn to_file(p: PersistedEstimates) -> FeeEstimates {
    let stats = |h: PersistedHorizon| ConfirmStats {
        decay: h.decay,
        scale: h.scale,
        feerate_avg: h.feerate_avg,
        tx_ct_avg: h.tx_ct_avg,
        conf_avg: h.conf_avg,
        fail_avg: h.fail_avg,
    };
    let [medium, short, long] = p.horizons;
    FeeEstimates {
        version_required: p.version_required,
        version_that_wrote: p.version_that_wrote,
        best_seen_height: p.best_seen_height,
        historical_first: p.historical_first,
        historical_best: p.historical_best,
        buckets: p.buckets,
        medium: stats(medium),
        short: stats(short),
        long: stats(long),
        trailing_bytes: 0,
    }
}

#[cfg(test)]
#[path = "fee_estimates_tests.rs"]
mod tests;
