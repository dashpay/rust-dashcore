//! The estimator's file: Core's constructor branches, the flush and step 6's gating.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use dash_coreimport::netstate::fee_estimates;
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_primitives::TxHash;
use dashd_mempool::fee::EstimatorTx;

use super::*;
use crate::init::{Lines, test_args, test_logger};

const POPULATED: &[u8] = include_bytes!(
    "../../dash-coreimport/tests/data/netstate/v24.0.0-rc.3/populated/fee_estimates.dat"
);

fn lines(lines: &Lines) -> Vec<String> {
    std::mem::take(&mut *lines.lock().unwrap())
}

/// A data directory holding `bytes` as `fee_estimates.dat`, last written `age` ago.
fn file_with(bytes: &[u8], age: Duration) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FEE_ESTIMATES_FILENAME);
    fs::write(&path, bytes).unwrap();
    File::options().write(true).open(&path).unwrap().set_modified(SystemTime::now() - age).unwrap();
    (dir, path)
}

fn load(bytes: &[u8], age: Duration, read_stale: bool) -> (NodeFeeEstimator, Vec<String>) {
    let (_dir, path) = file_with(bytes, age);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path, read_stale, logger);
    (node, lines(&sink))
}

fn default_state() -> PersistedEstimates {
    FeeEstimator::default().export(0)
}

fn failed(path: &Path) -> String {
    format!("Failed to read fee estimates from {}. Continue anyway.\n", path.display())
}

const UNABLE: &str =
    "CBlockPolicyEstimator::Read(): unable to read policy estimator data (non-fatal): ";

#[test]
fn a_missing_file_is_logged_and_the_defaults_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FEE_ESTIMATES_FILENAME);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    assert_eq!(lines(&sink), [format!("{} is not found. Continue anyway.\n", path.display())]);
    assert_eq!(node.estimator().export(0), default_state());
}

/// Core's file is read whole: its state comes back as the next write's.
#[test]
fn a_recent_file_is_read() {
    let (node, logged) = load(POPULATED, Duration::ZERO, false);
    assert_eq!(logged, Vec::<String>::new());
    let parsed = fee_estimates::parse(POPULATED).unwrap();
    let state = node.estimator().export(parsed.version_that_wrote);
    assert_eq!(fee_estimates::serialize(&to_file(state)), POPULATED);
}

/// More than 60 whole hours old: not read, unless `-acceptstalefeeestimates`.
#[test]
fn a_stale_file_is_read_only_when_accepted() {
    let (dir, path) = file_with(POPULATED, Duration::from_secs(61 * 3600 + 5));
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, Arc::clone(&logger));
    let too_old = format!(
        "Fee estimation file {} too old (age=61 > 60 hours) and will not be used to avoid serving stale estimates.\n",
        path.display()
    );
    assert_eq!(lines(&sink), [too_old]);
    assert_eq!(node.estimator().export(0), default_state());
    let node = NodeFeeEstimator::load(path, true, logger);
    assert_eq!(lines(&sink), Vec::<String>::new());
    assert_ne!(node.estimator().export(0), default_state());
    drop(dir);
    let (_, logged) = load(POPULATED, Duration::from_secs(60 * 3600 + 3599), false);
    assert_eq!(logged, Vec::<String>::new(), "60 whole hours is not too old");
}

/// A required version before 0.14.1 is ignored with Core's line and no failure.
#[test]
fn an_old_version_is_ignored_without_the_failure_line() {
    let mut bytes = 140_000i32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0; 8]);
    let (node, logged) = load(&bytes, Duration::ZERO, false);
    assert_eq!(
        logged,
        ["Read: incompatible old fee estimation data (non-fatal). Version: 140000\n"]
    );
    assert_eq!(node.estimator().export(0), default_state());
}

/// An old version in a file too short for the best seen height fails at the end of the file,
/// as Core reads that height before the version check.
// Core: policy/fees.cpp:976-986 at v24.0.2
#[test]
fn a_short_old_version_file_fails() {
    for len in 8..12 {
        let mut bytes = 140_000i32.to_le_bytes().to_vec();
        bytes.resize(len, 0);
        let (_dir, path) = file_with(&bytes, Duration::ZERO);
        let (logger, sink) = test_logger();
        let node = NodeFeeEstimator::load(path.clone(), false, logger);
        assert_eq!(lines(&sink), [format!("{UNABLE}end of file\n"), failed(&path)], "{len}");
        assert_eq!(node.estimator().export(0), default_state());
    }
}

/// A file that needs a newer reader than the Core pin is refused with Core's text.
#[test]
fn an_up_version_file_fails() {
    let mut bytes = POPULATED.to_vec();
    bytes[..4].copy_from_slice(&(CORE_CLIENT_VERSION + 1).to_le_bytes());
    let (_dir, path) = file_with(&bytes, Duration::ZERO);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    let up = format!("{UNABLE}up-version ({}) fee estimate file\n", CORE_CLIENT_VERSION + 1);
    assert_eq!(lines(&sink), [up, failed(&path)]);
    assert_eq!(node.estimator().export(0), default_state());
}

#[test]
fn a_corrupt_file_fails() {
    let truncated = &POPULATED[..POPULATED.len() - 1];
    let (_dir, path) = file_with(truncated, Duration::ZERO);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    let logged = lines(&sink);
    assert_eq!(logged.len(), 2, "{logged:?}");
    assert!(logged[0].starts_with(UNABLE), "{logged:?}");
    assert_eq!(logged[1], failed(&path));
    assert_eq!(node.estimator().export(0), default_state());
}

/// The write goes through a temporary file, renamed over the old one, then Core's line naming
/// the file alone; Core's version required and rdashd's own `CLIENT_VERSION` as the writer.
#[test]
fn the_flush_writes_the_file_and_logs_its_name() {
    let (dir, path) = file_with(POPULATED, Duration::ZERO);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    node.flush_fee_estimates();
    assert_eq!(lines(&sink), ["Flushed fee estimates to fee_estimates.dat.\n"]);
    let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, [FEE_ESTIMATES_FILENAME]);
    let written = fee_estimates::parse(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(written.version_required, 140_100);
    assert_eq!(i64::from(written.version_that_wrote), crate::CLIENT_VERSION);
    let mut expected = fee_estimates::parse(POPULATED).unwrap();
    expected.version_that_wrote = written.version_that_wrote;
    assert_eq!(fee_estimates::serialize(&written), fee_estimates::serialize(&expected));
}

#[test]
fn a_failed_write_is_logged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing").join(FEE_ESTIMATES_FILENAME);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    lines(&sink);
    node.flush_fee_estimates();
    let failed = format!("Failed to write fee estimates to {}. Continue anyway.\n", path.display());
    assert_eq!(lines(&sink), [failed]);
}

/// A rename that fails leaves no temporary file behind.
#[test]
fn a_failed_rename_removes_the_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FEE_ESTIMATES_FILENAME);
    fs::create_dir_all(path.join("occupied")).unwrap();
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(dir.path().join("none"), false, logger);
    let node = NodeFeeEstimator {
        path: path.clone(),
        ..node
    };
    lines(&sink);
    node.flush_fee_estimates();
    let failed = format!("Failed to write fee estimates to {}. Continue anyway.\n", path.display());
    assert_eq!(lines(&sink), [failed]);
    let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, [FEE_ESTIMATES_FILENAME]);
}

/// Shutdown's `Flush`: the tracked transactions leave as unconfirmed before the write.
#[test]
fn the_shutdown_flush_records_the_unconfirmed_first() {
    let (dir, path) = file_with(POPULATED, Duration::ZERO);
    let (logger, sink) = test_logger();
    let node = NodeFeeEstimator::load(path.clone(), false, logger);
    let height = node.estimator().export(0).best_seen_height;
    let tx = EstimatorTx {
        txid: TxHash::from([7; 32]),
        height,
        fee: 10_000,
        size: 200,
    };
    node.estimator().process_transaction(&tx, true);
    node.flush();
    assert!(!node.estimator().remove_tx(&tx.txid, false));
    assert_eq!(lines(&sink), ["Flushed fee estimates to fee_estimates.dat.\n"]);
    assert!(path.is_file());
    drop(dir);
}

fn chain(network: Network) -> ChainSetup {
    ChainParamsBuilder::new(network, Release::V24_0).build().unwrap()
}

fn init(
    argv: &[&str],
    network: Network,
) -> (Result<Option<Arc<NodeFeeEstimator>>, InitFailure>, Scheduler) {
    let args = test_args(argv);
    let (logger, _) = test_logger();
    let scheduler = Scheduler::new();
    (NodeFeeEstimator::init(&args, &chain(network), &logger, &scheduler), scheduler)
}

/// Step 6: an estimator with its hourly flush on the scheduler, none under `-blocksonly`.
#[test]
fn step_six_builds_the_estimator_unless_blocksonly() {
    let before = Instant::now();
    let (made, scheduler) = init(&[], Network::Regtest);
    assert!(made.ok().flatten().is_some());
    let (tasks, due) = scheduler.queue_info();
    assert_eq!(tasks, 1);
    let (first, _) = due.unwrap();
    assert!(first >= before + FEE_FLUSH_INTERVAL && first <= Instant::now() + FEE_FLUSH_INTERVAL);

    let (made, scheduler) = init(&["-blocksonly"], Network::Regtest);
    assert!(made.ok().flatten().is_none());
    assert_eq!(scheduler.queue_info().0, 0);
}

/// `-acceptstalefeeestimates` is regtest's alone: elsewhere it is Core's `InitError`.
#[test]
fn accepting_stale_estimates_is_regtest_only() {
    let (made, _) = init(&["-acceptstalefeeestimates"], Network::Regtest);
    assert!(made.ok().flatten().is_some());
    for (flag, network, id) in
        [("-testnet", Network::Testnet3, "test"), ("-chain=main", Network::Main, "main")]
    {
        let (made, scheduler) = init(&[flag, "-acceptstalefeeestimates"], network);
        let Err(InitFailure::Error(text)) = made else {
            panic!("{id}: not refused");
        };
        assert_eq!(text, format!("acceptstalefeeestimates is not supported on {id} chain."));
        assert_eq!(scheduler.queue_info().0, 0);
    }
}
