//! The ways an SPV client dies under `rdashd -spv` (SB18 S2b), injected through the `test-hooks`
//! feature (`src/test_hooks.rs`): each ends the node with exit status 1 and a
//! `*** SPV client stopped` line, and the next run opens the store. Run by
//! `cargo test -p rdashd --features test-hooks --test spv_hooks`.
#![cfg(unix)]

mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::net::Node;
use common::spv::*;
use common::*;

const STOPPED: &str = "*** SPV client stopped: ";
/// The store's background sync as the reporter.
const SYNC: &str = "SPV store sync failed: ";

fn hooked(mut cmd: Command, hook: &str) -> Command {
    cmd.env("RDASHD_TEST_HOOK", hook);
    cmd
}

/// A run with `hook` against `server`, to its own exit. Status 1 is an abort's. A store write's
/// fault is armed once the client has synced and stores nothing more by itself: then the server
/// mines a block for a header step, and leaves the client for the last target height, whose failed
/// write only the store's background sync can see. The network's row has no `-connect`: a client
/// kept to its configured peers saves none.
fn run_hook(home: &Path, datadir: &Path, server: &Node, hook: &str) -> Output {
    let (log, arm) = (debug_log(datadir), net(datadir).join("arm-fault"));
    let (peer, ready) = match hook {
        "spv-net-write" => (None, "SPV mode: store ".to_owned()),
        _ => {
            let synced = format!("FiltersSyncComplete(tip={})", server.block_count());
            (Some(connect(server)), synced)
        }
    };
    let peer: Vec<&str> = peer.iter().map(String::as_str).collect();
    let mut then: Option<Box<dyn FnOnce() + '_>> = match hook {
        "spv-header-write" => Some(Box::new(|| drop(server.generate(1)))),
        "spv-target-write" => Some(Box::new(|| server.set_network_active(false))),
        _ => None,
    };
    let (mut waits, mut armed) = (hook.ends_with("-write"), false);
    let cmd = hooked(spv(home, datadir, &peer), hook);
    let mut running = Running::spawn(cmd, log.clone());
    wait_until_within(&format!("{hook}'s exit"), PATIENCE * 2, || {
        if waits && log.exists() && read(&log).contains(&ready) {
            std::fs::write(&arm, "").unwrap();
            (waits, armed) = (false, true);
        } else if armed
            && !arm.exists()
            && let Some(then) = then.take()
        {
            then();
        }
        running.exited()
    });
    let out = running.wait();
    assert_eq!(out.status.code(), Some(1), "{hook}: {}", stderr(&out));
    out
}

/// The lines of `text` that say the client stopped.
fn stopped(text: &str) -> Vec<&str> {
    text.lines().filter_map(|line| line.split_once(STOPPED)).map(|(_, cause)| cause).collect()
}

/// The next run opens the store the last one left, syncs and stops cleanly.
fn restarts(home: &Path, datadir: &Path, server: &Node, height: i64) {
    let log = debug_log(datadir);
    let from = end(&log);
    let node = spawn_until_loaded(spv(home, datadir, &[&connect(server)]), log.clone());
    wait_synced(&log, from, height);
    node.stop_ok(libc::SIGTERM);
    let text = read(&log)[from..].to_owned();
    assert!(stopped(&text).is_empty(), "{text}");
    assert!(!net(datadir).join("spv.lock").exists(), "a clean stop");
}

/// T-FAILSTOP: the client's own faults, seen by its event handler, the panic hook or the liveness
/// job. After a header step's or the network's failed write, the store's background sync may
/// report first.
#[test]
fn a_dead_client_ends_the_node() {
    let home = RetainedHome::new("spv-failstop-");
    let mut server = filter_server(&home, 60);
    let rows: [(&str, &[&str], &str); 6] = [
        ("spv-header-write", &["a header step: ", SYNC], "fault hook HeaderWrite"),
        ("spv-net-write", &["NetStore write failed: peers.dat: ", SYNC], "fault hook NetWrite"),
        ("spv-target-write", &[SYNC], "fault hook TargetWrite"),
        ("spv-task-panic", &[""], "fault hook ManagerTick"),
        ("spv-latch", &[""], "test-hooks: injected latch"),
        ("spv-main-panic", &[""], "test-hooks: injected panic"),
    ];
    for (hook, sources, cause) in rows {
        let datadir = home.path().join(hook);
        private_dir(&datadir);
        run_hook(home.path(), &datadir, &server, hook);
        let text = read(&debug_log(&datadir));
        let causes = stopped(&text);
        assert_eq!(causes.len(), 1, "{hook}: {text}");
        let first = causes[0];
        assert!(sources.iter().any(|s| first.starts_with(s)), "{hook}: {first}");
        assert!(first.contains(cause), "{hook}: {first}");
        assert!(text.trim_end().ends_with("Shutdown: done"), "{hook}: {text}");
        assert!(!net(&datadir).join("rdashd.pid").exists(), "{hook}");
        if hook == "spv-latch" {
            assert!(!text.contains("Failed to flush the SPV store"), "one line a cause: {text}");
        }
        if hook == "spv-target-write" {
            assert!(text.contains("Failed to store the last target height: "), "{text}");
            server.set_network_active(true);
        }
        restarts(home.path(), &datadir, &server, server.block_count());
    }
    server.stop();
}

/// A latch that trips between the shutdown request and the host's shutdown is the shutdown's error,
/// though the client has stopped itself by then.
#[test]
fn a_fail_stop_after_the_shutdown_request_fails_the_shutdown() {
    let home = RetainedHome::new("spv-late-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 20);
    let log = debug_log(&datadir);
    let cmd = hooked(spv(home.path(), &datadir, &[&connect(&server)]), "spv-late-latch");
    let node = spawn_until_loaded(cmd, log.clone());
    wait_synced(&log, 0, 20);
    let out = node.stop(libc::SIGTERM);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = read(&log);
    let line = "*** Failed to flush the SPV store: test-hooks: injected late latch\n";
    assert_eq!(text.matches(line).count(), 1, "{text}");
    assert!(stopped(&text).is_empty(), "{text}");
    assert!(text.trim_end().ends_with("Shutdown: done"), "{text}");
    restarts(home.path(), &datadir, &server, 20);
    server.stop();
}

/// A panic in the host's shutdown, once the client has stopped, still runs the rest of it: the
/// runtime, the scheduler, the pid file and the lock.
#[test]
fn a_panic_in_shutdown_finishes_it() {
    let home = RetainedHome::new("spv-shutdown-");
    let mut server = filter_server(&home, 20);
    for (hook, line, count) in [
        ("spv-shutdown-panic", "test-hooks: injected shutdown panic", 1),
        ("spv-stop-flush", "*** Failed to flush the SPV store: ", 0),
    ] {
        let datadir = home.path().join(hook);
        private_dir(&datadir);
        let log = debug_log(&datadir);
        let cmd = hooked(spv(home.path(), &datadir, &[&connect(&server)]), hook);
        let node = spawn_until_loaded(cmd, log.clone());
        wait_synced(&log, 0, 20);
        let out = node.stop(libc::SIGTERM);
        assert_eq!(out.status.code(), Some(1), "{hook}: {}", stderr(&out));
        let text = read(&log);
        assert!(text.contains(line), "{hook}: {text}");
        assert_eq!(stopped(&text).len(), count, "{hook}: {text}");
        assert_eq!(text.matches("Shutdown: done").count(), 1, "{hook}: {text}");
        assert!(text.trim_end().ends_with("Shutdown: done"), "{hook}: {text}");
        assert!(!net(&datadir).join("rdashd.pid").exists(), "{hook}");
        restarts(home.path(), &datadir, &server, 20);
    }
    server.stop();
}

/// A panic before the log opens: its line is on stderr, and nothing was written.
#[test]
fn an_early_main_panic_is_reported_on_stderr() {
    let (home, datadir) = home_and_datadir();
    let out = output(hooked(spv(home.path(), &datadir, &["-connect=0"]), "spv-main-panic-early"));
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert_eq!(stopped(&text), ["panic: test-hooks: injected early panic"], "{text}");
    let log = debug_log(&datadir);
    let node = spawn_until_loaded(spv(home.path(), &datadir, &["-connect=0"]), log);
    node.stop_ok(libc::SIGTERM);
}

/// A start refused after the client was built, here for a wallet whose stored descriptor is damaged,
/// shuts it down as a running one: a stop that takes longer than one step of the wait is waited for,
/// not taken for a stalled runtime.
#[test]
fn a_failed_start_waits_for_a_slow_stop() {
    let (home, datadir) = home_and_datadir();
    let dir = datadir.join("testnet3");
    let log = dir.join("debug.log");
    let file = old_wallet(home.path(), &datadir);
    let mut bytes = std::fs::read(&file).unwrap();
    let at = bytes.windows(8).position(|w| w == b"pkh(tpub").expect("the descriptor's text");
    bytes[at + 2] = b'x';
    std::fs::write(&file, bytes).unwrap();

    let started = Instant::now();
    let out =
        output(hooked(idle_testnet(home.path(), &datadir, &["-wallet=old"]), "spv-slow-stop"));
    let took = started.elapsed();
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.ends_with("wallet.dat: Wallet corrupted\n"), "{text}");
    assert!(took >= Duration::from_secs(12), "{took:?}");
    let text = read(&log);
    assert!(text.contains("wallet-timer thread start"), "{text}");
    assert!(!text.contains("Failed to flush"), "{text}");
    assert!(text.trim_end().ends_with("Shutdown: done"), "{text}");
    assert!(!dir.join("spv.lock").exists(), "a clean stop");
}

/// With every worker blocked, only the liveness job can see the client is dead. An in-flight
/// `sendrawtransaction` hits `spv_call`'s bound and answers `-32603`, shutdown doesn't wait for the
/// wedged workers, the store stays unflushed, its lock file stays behind, and the next run takes
/// it over.
#[test]
fn a_stalled_runtime_ends_the_node() {
    let home = RetainedHome::new("spv-wedge-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 20);
    let log = debug_log(&datadir);
    let port = free_port();
    let rpcport = format!("-rpcport={port}");
    let conn = connect(&server);
    let started = Instant::now();
    let cmd = hooked(spv(home.path(), &datadir, &[&conn, &rpcport]), "spv-wedge");
    let mut running = Running::spawn(cmd, log.clone());
    wait_until("spv-wedge Done loading", || log.exists() && read(&log).contains("Done loading"));

    // Create a minimal valid raw transaction via the pure RPC (which needs no SPV worker), then
    // launch `sendrawtransaction` in flight while the runtime is wedged so it exercises `spv_call`.
    let auth = cookie(&datadir);
    let raw_reply = rpc(
        port,
        &auth,
        "createrawtransaction",
        r#"[[{"txid":"0101010101010101010101010101010101010101010101010101010101010101","vout":0}],{"data":"00"}]"#,
    );
    let raw_hex = raw_reply.result().to_owned();
    let inflight_auth = auth.clone();
    let inflight = std::thread::spawn(move || {
        // Wait until ~40 s into the 60 s stall window so the call is still in flight when
        // liveness triggers shutdown.
        std::thread::sleep(Duration::from_secs(40));
        rpc(port, &inflight_auth, "sendrawtransaction", &format!("[{raw_hex}]"))
    });

    wait_until_within("spv-wedge's exit", PATIENCE * 2, || running.exited());
    let out = running.wait();
    let took = started.elapsed();
    assert_eq!(out.status.code(), Some(1), "spv-wedge: {}", stderr(&out));
    assert!(took >= Duration::from_secs(60), "{took:?}");

    let reply = inflight.join().unwrap();
    let (status, err_json) = reply.error();
    assert_eq!(status, 500, "{err_json}");
    assert!(
        err_json.contains(r#""code":-32603"#)
            && err_json.contains("SPV broadcast timed out; the transaction may have been sent"),
        "{err_json}"
    );

    let text = read(&log);
    assert_eq!(stopped(&text), ["the SPV runtime made no progress for 60 s"], "{text}");
    let flush = "*** Failed to flush the SPV store: SPV runtime stalled; the store was not flushed";
    assert!(text.contains(flush), "{text}");
    assert!(text.trim_end().ends_with("Shutdown: done"), "{text}");
    assert!(net(&datadir).join("spv.lock").exists(), "the wedged run's lock file");
    restarts(home.path(), &datadir, &server, 20);
    server.stop();
}

/// T-SHUT: the store's lock is free before the data directory's is released.
#[test]
fn the_store_closes_before_the_data_directory_lock() {
    let home = RetainedHome::new("spv-lock-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 20);
    let log = debug_log(&datadir);
    let cmd = hooked(spv(home.path(), &datadir, &[&connect(&server)]), "spv-lock-probe");
    let node = spawn_until_loaded(cmd, log.clone());
    wait_synced(&log, 0, 20);
    node.stop_ok(libc::SIGTERM);
    let text = read(&log);
    assert!(text.contains("test-hook: spv.lock acquired\n"), "{text}");
    server.stop();
}

/// T-SLOW: a node whose event handler falls behind loses events, not the client.
#[test]
fn a_lagging_event_handler_is_no_failure() {
    let home = RetainedHome::new("spv-slow-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 60);
    let log = debug_log(&datadir);
    let cmd = hooked(spv(home.path(), &datadir, &[&connect(&server)]), "spv-slow-events");
    let node = spawn_until_loaded(cmd, log.clone());
    wait_until("a lag", || {
        server.generate(1);
        read(&log).contains("SyncEvent monitor lagged, skipped ")
    });
    // The last block's events come after the lag, so they are not lost.
    let tip = server.block_count() + 1;
    std::thread::sleep(Duration::from_secs(2));
    server.generate(1);
    let headers = format!("BlockHeadersStored(tip={tip})");
    wait_until(&headers, || read(&log).contains(&headers));
    node.stop_ok(libc::SIGTERM);
    let text = read(&log);
    assert!(stopped(&text).is_empty(), "{text}");
    server.stop();
}
