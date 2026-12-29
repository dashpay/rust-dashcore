//! Fault injection for the process tests (`tests/hooks.rs`), built only with the `test-hooks`
//! feature. `RDASHD_TEST_HOOK` picks one:
//! - `stack-overflow`: the main thread overflows its stack before anything else runs;
//! - `thread-stack-overflow`: another thread does, with as much room for its handler as on a
//!   processor with AVX-512; the process exits with 99 if the handler faults for want of room;
//! - `fault-in-handler-N`, `faults-in-handler-N`: signal N, whose handler then reads an address
//!   that is not mapped, once or each time it gets there;
//! - `term-during-init`: SIGTERM through the real handler just before `AppInitMain`;
//! - `abort-after-init`: an `AbortNode` once init is done;
//! - `wal-sync-fails-after-init`: the chainstate's next WAL sync fails (shutdown's first flush);
//! - `read-failed-after-init`: CH2's coins-read failure once init is done;
//! - `rng-order`: one line saying whether the process RNG's state exists just before the daemon
//!   step (`tests/hooks.rs`, BL-502 test 7);
//! - `hold-warmup`: the RPC server stays in warmup until `release-warmup` appears in the network
//!   data directory (`dashd_node`'s hook, as warmup ends inside init);
//! - `f01-park`: V makes the block `RDASHD_TEST_HOOK_BLOCK` names durable at the start of its ABC
//!   tail, writes `f01-ready` in the network data directory and parks (`dashd_node`'s hook, armed
//!   before the warmup ends; `tests/f01_restart.rs`, CH3b D223);
//! - `v-panic-at-block`: V panics at the start of the ABC tail of the block
//!   `RDASHD_TEST_HOOK_BLOCK` names (`dashd_node`'s hook, armed before the warmup ends;
//!   `tests/hooks.rs`, BL-586);
//! - `v-panic-in-first-shutdown-flush`, `v-panic-in-second-shutdown-flush`: V's flush side panics
//!   before its job in that shutdown flush (BL-674).
//!
//! Under `-spv` (`tests/spv_hooks.rs`), once the client runs unless said otherwise:
//! - `spv-header-write`, `spv-net-write`, `spv-target-write`: once `arm-fault` appears in the
//!   network data directory, which the hook then removes, the store's next commit of a header
//!   step, of the peers or of the last target height fails, and every later commit;
//! - `spv-task-panic`: a sync manager panics;
//! - `spv-slow-stop`: the client's shutdown takes [`SLOW_STOP`] longer;
//! - `spv-stop-flush`: the client's shutdown flush fails;
//! - `spv-latch`: the client's fail-stop latch trips;
//! - `spv-late-latch`: the latch trips once the shutdown was requested, and the client stops itself
//!   before the host stops it;
//! - `spv-wedge`: every worker of the SPV runtime blocks;
//! - `spv-slow-events`: every sync event takes the client's event handler 20 ms, from a bus of 4;
//! - `spv-main-panic`, `spv-main-panic-early`, `spv-shutdown-panic`: the main thread panics after
//!   init, before `AppInitMain`, or in shutdown once the client has stopped;
//! - `spv-lock-probe`: `dashd_node`'s, after the client's shutdown.

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dash_spv::SpvFailStop;
use dash_spv::fault_hooks::{self, Fault};
use dashd_node::Node;
use dashd_node::abort::AbortSink as _;

use crate::spv::SpvClient;

fn hook() -> Option<String> {
    std::env::var("RDASHD_TEST_HOOK").ok()
}

/// First in `main`, once the crash handlers are set.
#[cfg(unix)]
pub fn at_start() {
    #[expect(unconditional_recursion)]
    #[inline(never)]
    fn deeper(n: u64) -> u64 {
        let frame = std::hint::black_box([n; 64]);
        deeper(n + 1) + frame[0]
    }
    let Some(hook) = hook() else {
        return;
    };
    if hook == "stack-overflow" {
        std::hint::black_box(deeper(0));
    }
    if hook == "thread-stack-overflow" {
        ONE_PASS.store(true, Ordering::SeqCst);
        let overflow = || {
            as_with_avx512();
            std::hint::black_box(deeper(0));
        };
        std::thread::spawn(overflow).join().unwrap();
    }
    for (name, faults) in [("fault-in-handler-", 1), ("faults-in-handler-", usize::MAX)] {
        let Some(sig) = hook.strip_prefix(name) else {
            continue;
        };
        FAULTS_IN_HANDLER.store(faults, Ordering::SeqCst);
        // SAFETY: raising a signal whose handler is installed.
        unsafe {
            libc::raise(sig.parse().unwrap());
        }
    }
}

/// Leaves the handler as much of the runtime's stack as it has with AVX-512, whose signal frame
/// takes 3632 bytes of it. Elsewhere the runtime's stack stays.
#[cfg(unix)]
fn as_with_avx512() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // SAFETY: only reads the auxiliary vector.
        let frame = unsafe { libc::getauxval(libc::AT_MINSIGSTKSZ) } as usize;
        if (1..3632).contains(&frame) {
            assert!(crate::crash::set_handler_stack(libc::SIGSTKSZ - (3632 - frame)));
        }
    }
}

#[cfg(unix)]
static FAULTS_IN_HANDLER: AtomicUsize = AtomicUsize::new(0);
/// A fault in the handler ends the process with [`SECOND_PASS`].
#[cfg(unix)]
static ONE_PASS: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static PASSES: AtomicUsize = AtomicUsize::new(0);
#[cfg(unix)]
const SECOND_PASS: i32 = 99;

/// In the crash handler, where it reads the stack and where a fault in it comes back to it.
#[cfg(unix)]
pub fn in_crash_handler() {
    if PASSES.fetch_add(1, Ordering::SeqCst) > 0 && ONE_PASS.load(Ordering::SeqCst) {
        // SAFETY: async-signal-safe.
        unsafe { libc::_exit(SECOND_PASS) };
    }
    let left = FAULTS_IN_HANDLER.load(Ordering::SeqCst);
    if left > 0 {
        FAULTS_IN_HANDLER.store(left - 1, Ordering::SeqCst);
        // SAFETY: none, the fault is the purpose: nothing is mapped in the first page.
        std::hint::black_box(unsafe { std::ptr::without_provenance::<u8>(8).read_volatile() });
    }
}

/// Before `AppInitMain`: the signal arrives during init, and init goes on only once the signals
/// thread has acted on it.
pub fn before_app_init_main(node: &Node) {
    match hook().as_deref() {
        Some("term-during-init") => {}
        Some("spv-main-panic-early") => panic!("test-hooks: injected early panic"),
        _ => return,
    }
    // SAFETY: raising a signal whose handler is installed.
    #[cfg(unix)]
    unsafe {
        libc::raise(libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !node.shutdown.shutdown_requested() {
        assert!(Instant::now() < deadline, "the SIGTERM was not acted on");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Just before the daemon step: whether the process RNG's state exists yet.
pub fn before_daemonize(node: &Node) {
    if hook().as_deref() == Some("rng-order") {
        node.ui.logger().log_printf(&format!(
            "test-hooks: process RNG state before the daemon step: {}\n",
            dashd_random::state_created()
        ));
    }
}

/// After a successful init, before `main` waits for the shutdown.
pub fn after_init(node: &mut Node) {
    match hook().as_deref() {
        Some("abort-after-init") => node.abort.abort_node("test-hooks: injected abort", None),
        Some("read-failed-after-init") => node.abort.read_failed("test-hooks: injected read"),
        Some("wal-sync-fails-after-init") => node.fail_next_wal_sync(),
        Some("v-panic-in-first-shutdown-flush") => node.panic_v_in_shutdown_flush(false),
        Some("v-panic-in-second-shutdown-flush") => node.panic_v_in_shutdown_flush(true),
        Some("spv-main-panic") => panic!("test-hooks: injected panic"),
        _ => {}
    }
}

/// The SPV client's `run`: under `spv-slow-events` with its event monitor on a small bus, under
/// `spv-net-write` with a peers save every second.
pub async fn spv_run<F: Future>(run: F) -> F::Output {
    match hook().as_deref() {
        Some("spv-slow-events") => return fault_hooks::with_monitor_event_capacity(4, run).await,
        Some("spv-net-write") => fault_hooks::dump_every(Duration::from_secs(1)),
        _ => {}
    }
    run.await
}

/// The SPV client runs on `rt`.
pub fn after_spv_start(rt: &tokio::runtime::Runtime, latch: &SpvFailStop, spv_dir: &Path) {
    let arm_later = |fault| {
        let file = spv_dir.with_file_name("arm-fault");
        rt.spawn(async move {
            while !file.exists() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            fault_hooks::arm(fault);
            let _ = std::fs::remove_file(&file);
        });
    };
    match hook().as_deref() {
        Some("spv-header-write") => arm_later(Fault::HeaderWrite),
        Some("spv-net-write") => arm_later(Fault::NetWrite),
        Some("spv-target-write") => arm_later(Fault::TargetWrite),
        Some("spv-stop-flush") => fault_hooks::arm(Fault::StopFlush),
        Some("spv-task-panic") => fault_hooks::arm(Fault::ManagerTick),
        Some("spv-latch") => latch.trip("test-hooks: injected latch"),
        Some("spv-wedge") => {
            for _ in 0..rt.metrics().num_workers() {
                rt.spawn(async {
                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                });
            }
        }
        _ => {}
    }
}

/// The SPV client's sync event handler.
pub fn on_spv_sync_event() {
    if hook().as_deref() == Some("spv-slow-events") {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// In the SPV host's interrupt, before its shutdown.
pub fn in_spv_interrupt(client: Option<&SpvClient>) {
    let (Some("spv-late-latch"), Some(client)) = (hook().as_deref(), client) else {
        return;
    };
    client.fail_stop().trip("test-hooks: injected late latch");
    let deadline = Instant::now() + Duration::from_secs(30);
    while client.is_running() {
        assert!(Instant::now() < deadline, "the client did not stop itself");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// More than one step of the wait for the client's stop.
const SLOW_STOP: Duration = Duration::from_secs(12);

/// Before the SPV client's own shutdown, on its runtime.
pub async fn before_spv_stop() {
    if hook().as_deref() == Some("spv-slow-stop") {
        tokio::time::sleep(SLOW_STOP).await;
    }
}

/// In the SPV host's shutdown, once the client has stopped; the first time only.
pub fn in_spv_shutdown() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::SeqCst) && hook().as_deref() == Some("spv-shutdown-panic") {
        panic!("test-hooks: injected shutdown panic");
    }
}
