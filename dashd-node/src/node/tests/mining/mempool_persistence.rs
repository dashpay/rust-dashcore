use std::fs;
#[cfg(unix)]
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dash_consensus::primitives::BlockHash;
use dash_coreimport::netstate::mempool;
use dashd_chainstate::chain::{Blocking, Queued, ValidationInterface, ValidationSignals};
use dashd_mempool::api::MempoolHandle;
use dashd_mining::MiningSafety;

use super::*;

fn boot(dir: &Path, args: &[&str]) -> (Node, Lines) {
    let (mut node, lines, errors) = start(dir, args);
    assert!(node.app_init_early() && node.app_init_main(), "{:?}", errors.lock().unwrap());
    assert!(node.steps.join_import());
    (node, lines)
}

#[test]
fn mempool_round_trip_keeps_entry_time_deltas_and_initial_broadcast() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("regtest/mempool.dat");
    let (mut first, table, coins) = matured(dir.path(), &["-mocktime=1800000000"]);
    let pooled = spend(coins[0], 5000);
    let old = spend(coins[1], 5000);
    accept(&first, &pooled);
    let absent = TxHash::from([7; 32]);
    let pool = first.mempool().unwrap().pool();
    pool.prioritise(&pooled.txid(), 17);
    pool.prioritise(&absent, -23);
    pool.add_unbroadcast_tx(pooled.txid());
    let time = pool.info(&pooled.txid()).unwrap().time;
    drop(table);
    first.shutdown();
    drop(first);
    assert!(!dir.path().join("mempool.dat").exists());
    let file = fs::read(&path).unwrap();
    let snapshot = mempool::parse(&file).unwrap();
    assert_eq!(snapshot.txs.len(), 1);
    assert_eq!(snapshot.deltas.len(), 1);
    assert_eq!(snapshot.deltas[absent.as_bytes()], -23);

    let restart_time = time + 600;
    let mocktime = format!("-mocktime={restart_time}");
    let args = ["-acceptnonstdtxn", &mocktime];
    let (mut node, lines) = boot(dir.path(), &args);
    let pool = node.mempool().unwrap().pool();
    let entry = pool.info(&pooled.txid()).unwrap();
    assert_eq!((entry.time, entry.fee_delta), (time, 17));
    assert_eq!(pool.read().deltas()[&absent], -23);
    assert!(pool.is_unbroadcast_tx(&pooled.txid()));
    let (signals, first_seen) = node.first_seen.as_ref().unwrap();
    signals.sync(&mut dashd_chainstate::chain::Blocking).unwrap();
    let mining = MiningFirstSeen::new(Arc::clone(first_seen));
    assert!(mining.is_tx_safe_for_mining(&pooled.txid()));
    node.clock.set_mocktime(restart_time - 1);
    assert!(!mining.is_tx_safe_for_mining(&pooled.txid()));
    node.clock.set_mocktime(restart_time);

    let below_relay_fee = spend(coins[2], 1);
    let records = [
        (pooled.core_serialize(), time, 0),
        (below_relay_fee.core_serialize(), time, 0),
        (old.core_serialize(), restart_time - pool.read().options().expiry_secs, 4),
    ];
    let mut bytes = Vec::new();
    mempool::write_records(&mut bytes, records.into_iter(), std::iter::empty()).unwrap();
    mempool::write_unbroadcast(&mut bytes, [*absent.as_bytes(), [8; 32]].into_iter()).unwrap();
    fs::write(&path, bytes).unwrap();
    node.mempool().unwrap().load(&path, &node.shutdown, node.ui.logger());
    assert!(!pool.read().exists(&below_relay_fee.txid()));
    assert!(!pool.read().exists(&old.txid()));
    assert_eq!(pool.read().deltas()[&old.txid()], 4);
    assert!(!pool.is_unbroadcast_tx(&absent));
    assert!(has(
        &lines,
        "Imported mempool transactions from disk: 0 succeeded, 1 failed, 1 expired, 1 already there, 2 waiting for initial broadcast\n"
    ));
    node.shutdown();
    drop(node);

    // Cut the original dump inside its delta map, after the complete transaction record.
    fs::write(&path, &file[..16 + snapshot.txs[0].raw.len() + 16 + 1 + 32]).unwrap();
    let (node, lines) = boot(dir.path(), &args);
    assert!(node.mempool().unwrap().load_tried());
    let pool = node.mempool().unwrap().pool();
    assert_eq!(pool.info(&pooled.txid()).unwrap().fee_delta, 17);
    assert!(!pool.read().deltas().contains_key(&absent));
    assert!(!pool.is_unbroadcast_tx(&pooled.txid()));
    assert!(has(&lines, "Failed to deserialize mempool data on disk:"));
    assert!(!has(&lines, "Imported mempool transactions from disk:"));
}

#[test]
fn missing_mempool_and_failed_dump_allow_start_and_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, lines) = boot(dir.path(), &[]);
    assert!(node.mempool().unwrap().load_tried());
    assert!(has(&lines, "Failed to open mempool file from disk. Continuing anyway.\n"));
    let net = dir.path().join("regtest");
    let path = net.join("mempool.dat");
    fs::write(&path, b"previous").unwrap();
    fs::create_dir(net.join("mempool.dat.new")).unwrap();
    assert!(!node.mempool().unwrap().dump(&path, node.ui.logger()));
    node.shutdown();
    assert_eq!(fs::read(path).unwrap(), b"previous");
    assert!(!has(&lines, "Failed to dump mempool:"));
    assert!(has(&lines, "Shutdown: done"));
}

#[test]
fn mempool_header_errors_and_versions_have_distinct_logs() {
    let dir = tempfile::tempdir().unwrap();
    let net = dir.path().join("regtest");
    fs::create_dir(&net).unwrap();
    for (word, malformed) in [(2_u64, false), (1, true)] {
        fs::write(net.join("mempool.dat"), word.to_le_bytes()).unwrap();
        let (node, lines) = boot(dir.path(), &[]);
        assert!(node.mempool().unwrap().load_tried());
        assert_eq!(has(&lines, "Failed to deserialize mempool data on disk:"), malformed);
        assert!(!has(&lines, "mempool transactions from disk"));
    }
}

#[test]
fn disabled_mempool_persistence_skips_both_io_slots() {
    let dir = tempfile::tempdir().unwrap();
    let net = dir.path().join("regtest");
    fs::create_dir(&net).unwrap();
    let path = net.join("mempool.dat");
    let mut bytes = Vec::new();
    mempool::write_records(
        &mut bytes,
        std::iter::empty::<(&[u8], i64, i64)>(),
        [([9; 32], 37)].into_iter(),
    )
    .unwrap();
    mempool::write_unbroadcast(&mut bytes, std::iter::empty()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let (mut node, lines) = boot(dir.path(), &["-persistmempool=0"]);
    assert!(node.mempool().unwrap().load_tried());
    assert!(node.mempool().unwrap().pool().read().deltas().is_empty());
    node.shutdown();
    assert!(!has(&lines, "mempool transactions from disk"));
    assert!(!has(&lines, "Dumped mempool:"));
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn savemempool_dumps_the_network_file_with_or_without_persistence() {
    for args in [&[][..], &["-persistmempool=0"][..]] {
        let dir = tempfile::tempdir().unwrap();
        let (mut node, table, coins) = matured(dir.path(), args);
        let tx = spend(coins[0], 5_000);
        accept(&node, &tx);
        let path = dir.path().join("regtest").join("mempool.dat");
        let reply = crate::chain::tests::rpc(&table, "savemempool", "[]").expect("saved");
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply, serde_json::json!({ "filename": path.to_str().unwrap() }));
        let bytes = fs::read(&path).unwrap();
        let dump = mempool::parse(&bytes).unwrap();
        assert_eq!(dump.txs[0].txid, *tx.txid().as_bytes());
        node.shutdown();
    }
}

#[test]
fn savemempool_refuses_before_the_load_is_tried_and_on_dump_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _) = boot(dir.path(), &[]);
    let table = command_table(&node, dir.path());
    let path = dir.path().join("regtest/mempool.dat.new");
    fs::create_dir(&path).unwrap();
    let answer = crate::chain::tests::rpc(&table, "savemempool", "[]");
    assert_eq!(
        answer,
        Err((-1, r#"{"code":-1,"message":"Unable to dump mempool to disk"}"#.into()))
    );
    node.shutdown();
}

#[test]
fn shutdown_during_mempool_load_preserves_the_previous_dump() {
    let dir = tempfile::tempdir().unwrap();
    let net = dir.path().join("regtest");
    fs::create_dir(&net).unwrap();
    let path = net.join("mempool.dat");
    let raw = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut bytes = Vec::new();
    mempool::write_records(&mut bytes, [(raw, 0, 3); 3].into_iter(), [([8; 32], 2)].into_iter())
        .unwrap();
    mempool::write_unbroadcast(&mut bytes, std::iter::empty()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let (mut node, lines, _) = start(dir.path(), &[]);
    let shutdown = Arc::clone(&node.shutdown);
    node.ui.logger().push_back_callback(move |s| {
        if s.contains("33% (tried 1, 2 remaining)") {
            shutdown.start_shutdown();
        }
    });
    assert!(node.app_init_early());
    node.app_init_main();
    assert!(node.steps.join_import());
    let pool = node.mempool().unwrap();
    assert!(node.shutdown.shutdown_requested());
    assert!(!pool.load_tried());
    let id = TxHash::from(mempool::parse(&bytes).unwrap().txs[0].txid);
    assert_eq!(pool.pool().read().deltas()[&id], 6);
    assert!(!has(&lines, "Imported mempool transactions from disk:"));
    node.shutdown();
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(!has(&lines, "Dumped mempool:"));
}

#[test]
fn an_assert_after_the_load_keeps_the_previous_dump() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    fs::write(&path, b"previous").unwrap();
    node.mempool().unwrap().pool().prioritise(&TxHash::from([5; 32]), 11);
    node.steps.chainstate().trip_latch(V_PANIC_SITE, "the chain actor panicked");
    node.abort.abort_node("V panicked: x", None);
    node.shutdown();
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    assert!(!has(&lines, "Dumped mempool:"));
}

#[test]
fn a_dump_larger_than_the_load_reads_keeps_the_previous_file() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    let pool = node.mempool().unwrap();
    pool.pool().prioritise(&TxHash::from([6; 32]), 9);
    let size = 8 + 8 + 1 + 32 + 8 + 1;
    fs::write(&path, b"previous").unwrap();
    assert!(!pool.dump_within(&path, node.ui.logger(), size - 1, fs::File::sync_all));
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    assert!(lines.lock().unwrap().iter().any(|s| s.contains("Failed to dump mempool:")
        && s.contains(&format!("{size} bytes"))
        && s.ends_with(". Continuing anyway.\n")));
    assert!(pool.dump_within(&path, node.ui.logger(), size, fs::File::sync_all));
    assert_eq!(mempool::parse(&fs::read(&path).unwrap()).unwrap().deltas.len(), 1);
    node.shutdown();
}

#[cfg(unix)]
#[test]
fn mempool_dump_sync_failure_keeps_previous_file_and_logs_file_commit_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    fs::write(&path, b"previous").unwrap();
    assert!(!node.mempool().unwrap().dump_within(
        &path,
        node.ui.logger(),
        mempool::MAX_MEMPOOL_DAT_SIZE,
        |_| { Err(io::Error::from_raw_os_error(libc::EIO)) }
    ));
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    assert!(path.with_extension("dat.new").is_file());
    let failure = "Failed to dump mempool: FileCommit failed. Continuing anyway.\n";
    #[cfg(target_os = "linux")]
    {
        let detail = "fdatasync failed: Input/output error (5)\n";
        let mut logged = lines.lock().unwrap().clone().into_iter();
        assert!(logged.any(|line| line.ends_with(&detail)), "missing {detail:?}");
        assert!(logged.any(|line| line.ends_with(failure)), "missing {failure:?} after {detail:?}");
    }
    #[cfg(not(target_os = "linux"))]
    assert!(has(&lines, failure));
}

/// A dump that fits the write buffer reaches the disk only at the final flush, as Core's stdio
/// does: `/dev/full` fails it, and Core's `FileCommit` logs the `fflush` line.
// Core: v24.0.2 src/util/fs_helpers.cpp:124-127, src/kernel/mempool_persist.cpp:181-182, :193
#[cfg(target_os = "linux")]
#[test]
fn mempool_dump_flush_failure_logs_file_commit_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    fs::write(&path, b"previous").unwrap();
    std::os::unix::fs::symlink("/dev/full", path.with_extension("dat.new")).unwrap();
    assert!(!node.mempool().unwrap().dump(&path, node.ui.logger()));
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    let detail = "fflush failed: No space left on device (28)\n";
    let failure = "Failed to dump mempool: FileCommit failed. Continuing anyway.\n";
    let mut logged = lines.lock().unwrap().clone().into_iter();
    assert!(logged.any(|line| line.ends_with(detail)), "missing {detail:?}");
    assert!(logged.any(|line| line.ends_with(failure)), "missing {failure:?} after {detail:?}");
    assert!(!has(&lines, "sync failed: "));
}

#[cfg(unix)]
#[test]
fn injected_einval_obeys_the_platform_mempool_sync_rule() {
    let dir = tempfile::tempdir().unwrap();
    let (node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    fs::write(&path, b"previous").unwrap();
    let dumped = node.mempool().unwrap().dump_within(
        &path,
        node.ui.logger(),
        mempool::MAX_MEMPOOL_DAT_SIZE,
        |_| Err(io::Error::from_raw_os_error(libc::EINVAL)),
    );
    if cfg!(target_vendor = "apple") {
        assert!(!dumped);
        assert_eq!(fs::read(path).unwrap(), b"previous");
        assert!(has(&lines, "Failed to dump mempool: FileCommit failed. Continuing anyway.\n"));
    } else {
        assert!(dumped);
        mempool::parse(&fs::read(&path).unwrap()).unwrap();
        assert!(!path.with_extension("dat.new").exists());
        assert!(has(&lines, "Dumped mempool:"));
        assert!(!has(&lines, "sync failed: "));
        assert!(!has(&lines, "Failed to dump mempool"));
    }
}

#[test]
fn mempool_dump_rename_failure_keeps_destination_and_logs_rename_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (node, lines) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"previous").unwrap();
    assert!(!node.mempool().unwrap().dump(&path, node.ui.logger()));
    assert_eq!(fs::read(path.join("keep")).unwrap(), b"previous");
    assert!(path.with_extension("dat.new").is_file());
    assert!(has(&lines, "Failed to dump mempool: Rename failed. Continuing anyway.\n"));
}

#[cfg(target_os = "linux")]
#[test]
fn einval_from_file_sync_still_renames_the_mempool_dump() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, lines) = boot(dir.path(), &[]);
    let net = dir.path().join("regtest");
    let path = net.join("mempool.dat");
    fs::write(&path, b"previous").unwrap();
    std::os::unix::fs::symlink("/dev/null", net.join("mempool.dat.new")).unwrap();
    node.shutdown();
    assert!(has(&lines, "Dumped mempool"));
    assert!(!has(&lines, "Failed to dump mempool"));
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
}

#[test]
fn the_shutdown_dump_follows_the_callback_drain_and_precedes_the_first_flush() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    node.steps.probe = Some(Box::new(move |point| {
        let point = match point {
            crate::steps::Point::VStopped => "stopped",
            crate::steps::Point::Flush {
                ..
            } => "flush",
            crate::steps::Point::Import => "import",
        };
        record.lock().unwrap().push((point, path.exists()));
    }));
    node.shutdown();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0], ("stopped", false));
    assert_eq!(seen[1], ("flush", true));
}

/// A fail-safe on the drain test's waits: a regression that never reaches `VStopped` or never
/// enqueues the drain's barrier records a timeout marker and fails the order assertions.
const DRAIN_TEST_BOUND: Duration = Duration::from_secs(60);

struct DrainObserver {
    signals: ValidationSignals,
    started: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<usize>>,
    flushed: Arc<AtomicBool>,
    path: PathBuf,
    seen: Arc<Mutex<Vec<(&'static str, bool)>>>,
}

impl ValidationInterface for DrainObserver {
    fn chain_state_flushed(&self, _: &[BlockHash]) {
        let Some(started) = self.started.lock().unwrap().take() else {
            return;
        };
        let _ = started.send(());
        let Ok(pending_at_stop) = self.release.lock().unwrap().recv_timeout(DRAIN_TEST_BOUND)
        else {
            self.seen.lock().unwrap().push(("no VStopped within the bound", self.path.exists()));
            return;
        };
        let deadline = Instant::now() + DRAIN_TEST_BOUND;
        while self.signals.callbacks_pending() <= pending_at_stop
            && !self.flushed.load(Ordering::Acquire)
        {
            if Instant::now() >= deadline {
                self.seen
                    .lock()
                    .unwrap()
                    .push(("no drain barrier within the bound", self.path.exists()));
                return;
            }
            std::thread::yield_now();
        }
        self.seen.lock().unwrap().push(("drain", self.path.exists()));
    }
}

/// The callback drain completes before the shutdown dump writes `mempool.dat`: a callback held
/// until `VStopped` and released once `drain_background_callbacks` enqueues its barrier observes
/// no `mempool.dat` yet, while the first shutdown flush observes it.
// Core: v24.0.2 src/init.cpp:361-384
#[test]
fn the_shutdown_dump_waits_for_the_callback_drain() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _) = boot(dir.path(), &[]);
    let path = dir.path().join("regtest/mempool.dat");
    let signals = node.steps.chain().unwrap().signals().clone();
    signals.sync(&mut Blocking).unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let flushed = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::new()));

    signals.register(Arc::new(DrainObserver {
        signals: signals.clone(),
        started: Mutex::new(Some(started_tx)),
        release: Mutex::new(release_rx),
        flushed: Arc::clone(&flushed),
        path: path.clone(),
        seen: Arc::clone(&seen),
    }));
    signals.enqueue(Queued::ChainStateFlushed(Vec::new()));
    started_rx.recv_timeout(DRAIN_TEST_BOUND).expect("the held callback starts");

    let record = Arc::clone(&seen);
    let probe_path = path.clone();
    let probe_flushed = Arc::clone(&flushed);
    let probe_signals = signals.clone();
    node.steps.probe = Some(Box::new(move |point| match point {
        crate::steps::Point::VStopped => {
            record.lock().unwrap().push(("stopped", probe_path.exists()));
            let _ = release_tx.send(probe_signals.callbacks_pending());
        }
        crate::steps::Point::Flush {
            ..
        } => {
            probe_flushed.store(true, Ordering::Release);
            record.lock().unwrap().push(("flush", probe_path.exists()));
        }
        crate::steps::Point::Import => {
            record.lock().unwrap().push(("import", probe_path.exists()));
        }
    }));

    node.shutdown();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0], ("stopped", false));
    assert_eq!(seen[1], ("drain", false));
    assert_eq!(seen[2], ("flush", true));
}
