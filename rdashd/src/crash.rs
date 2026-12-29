//! Core's `RegisterPrettySignalHandlers`: a signal whose default action is a core dump is reported
//! on stderr and in the debug log, then the process aborts.
//!
//! The handler stores the stack's addresses and wakes the signals thread, which reports. Without an
//! answer in time it writes the first line itself, and an alarm aborts the process if that hangs.
// Core: v24.0.7 src/stacktraces.cpp:771-872

use std::ffi::{CStr, c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use dash_args::crashinfo::{CrashInfo, crash_info_str};
use dashd_node::logging::Logger;

const SIGNALS: &[c_int] = &[
    libc::SIGABRT,
    libc::SIGBUS,
    libc::SIGFPE,
    libc::SIGILL,
    libc::SIGQUIT,
    libc::SIGSEGV,
    libc::SIGSYS,
    libc::SIGTRAP,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    #[cfg(target_vendor = "apple")]
    libc::SIGEMT,
];

/// Core: `GetStackFrames(0, 16)`.
const MAX_FRAMES: usize = 16;
/// How long the handler waits for the report, in steps of 10 ms.
const WAIT_STEPS: usize = 500;
/// The seconds after which a handler that still runs is ended.
const ALARM: libc::c_uint = 10;

/// Each signal's first line, by [`SIGNALS`]' order.
static LINES: OnceLock<Vec<String>> = OnceLock::new();
/// The thread whose signal is reported, by its `pthread_self`; 0 for none.
static CRASHED: AtomicUsize = AtomicUsize::new(0);
/// The signal it got.
static SIGNAL: AtomicI32 = AtomicI32::new(0);
/// The signals [`CRASHED`]'s thread got while it handled that one.
static NESTED: AtomicUsize = AtomicUsize::new(0);
/// The thread that calls [`report`], likewise.
static REPORTER: AtomicUsize = AtomicUsize::new(0);
/// The signal to report, 0 for none.
static PENDING: AtomicI32 = AtomicI32::new(0);
/// The first line on stderr has its writer: the signals thread, or a handler that waited in vain.
static HEADED: AtomicBool = AtomicBool::new(false);
static REPORTED: AtomicBool = AtomicBool::new(false);
static FRAMES: [AtomicPtr<c_void>; MAX_FRAMES] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; MAX_FRAMES];
static FRAME_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(any(target_env = "gnu", target_vendor = "apple"))]
fn stack(frames: &mut [*mut c_void; MAX_FRAMES]) -> usize {
    // SAFETY: `frames` has room for `MAX_FRAMES` addresses. `install` made the first call, which
    // loads the unwinder; later ones do not allocate.
    let n = unsafe { libc::backtrace(frames.as_mut_ptr(), MAX_FRAMES as c_int) };
    usize::try_from(n).unwrap_or(0)
}

#[cfg(not(any(target_env = "gnu", target_vendor = "apple")))]
fn stack(_: &mut [*mut c_void; MAX_FRAMES]) -> usize {
    0
}

fn this_thread() -> usize {
    // SAFETY: `pthread_self` is async-signal-safe and cannot fail.
    unsafe { libc::pthread_self() as usize }
}

fn pause() {
    // SAFETY: `poll` is async-signal-safe, and with no descriptors it only waits.
    unsafe {
        libc::poll(std::ptr::null_mut(), 0, 10);
    }
}

fn index(sig: c_int) -> Option<usize> {
    SIGNALS.iter().position(|&s| s == sig)
}

/// Writes `bytes` to stderr, async-signal-safe and without std's lock.
fn write_stderr(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is readable for its length.
        let n = unsafe { libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len()) };
        match usize::try_from(n) {
            Ok(n) if n > 0 => bytes = &bytes[n..],
            _ => return,
        }
    }
}

fn write_first_line(sig: c_int) {
    if let Some(line) = index(sig).and_then(|i| LINES.get()?.get(i))
        && !HEADED.swap(true, Ordering::SeqCst)
    {
        write_stderr(line.as_bytes());
    }
}

/// Ends the process in [`ALARM`] seconds, whatever hangs until then: `backtrace` is not on the
/// list of async-signal-safe functions, and a write to a full pipe can block.
fn arm() {
    // SAFETY: all are async-signal-safe; the zeroed structures are valid.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGALRM, on_alarm as extern "C" fn(c_int) as libc::sighandler_t);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGALRM);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::alarm(ALARM);
    }
}

extern "C" fn on_alarm(_: c_int) {
    abort();
}

/// Async-signal-safe but for `backtrace`, which [`install`] has loaded and [`arm`] bounds.
extern "C" fn handle(sig: c_int) {
    let me = this_thread();
    match CRASHED.compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {
            SIGNAL.store(sig, Ordering::SeqCst);
            arm();
            store_stack();
        }
        // Again in here: the first signal is reported, with the frames stored so far.
        Err(thread) if thread == me => {
            if NESTED.fetch_add(1, Ordering::SeqCst) > 0 {
                abort();
            }
            #[cfg(feature = "test-hooks")]
            crate::test_hooks::in_crash_handler();
        }
        // The other thread is on its way to the abort.
        Err(_) => {
            for _ in 0..2 * WAIT_STEPS {
                pause();
            }
            abort();
        }
    }
    let sig = SIGNAL.load(Ordering::SeqCst);
    let reporter = REPORTER.load(Ordering::SeqCst);
    if reporter != 0 && reporter != me {
        PENDING.store(sig, Ordering::SeqCst);
        crate::signals::wake();
        for _ in 0..WAIT_STEPS {
            if REPORTED.load(Ordering::SeqCst) {
                break;
            }
            pause();
        }
    }
    write_first_line(sig);
    abort();
}

fn store_stack() {
    #[cfg(feature = "test-hooks")]
    crate::test_hooks::in_crash_handler();
    let mut frames = [std::ptr::null_mut(); MAX_FRAMES];
    let n = stack(&mut frames);
    for (slot, frame) in FRAMES.iter().zip(frames) {
        slot.store(frame, Ordering::SeqCst);
    }
    FRAME_COUNT.store(n, Ordering::SeqCst);
}

/// Dies of SIGABRT, without coming back to [`handle`].
fn abort() -> ! {
    // SAFETY: both are async-signal-safe.
    unsafe {
        libc::signal(libc::SIGABRT, libc::SIG_DFL);
        libc::abort();
    }
}

/// The bytes the kernel needs at most to enter a handler, about 3600 with AVX-512.
fn signal_frame() -> usize {
    #[cfg(target_os = "linux")]
    // SAFETY: only reads the auxiliary vector; 0 when an older kernel does not say.
    let dynamic = unsafe { libc::getauxval(libc::AT_MINSIGSTKSZ) } as usize;
    #[cfg(not(target_os = "linux"))]
    let dynamic = 0;
    dynamic.max(libc::MINSIGSTKSZ)
}

/// Gives this thread a stack of `size` bytes for the handlers of SIGSEGV and SIGBUS, below it a
/// page that is not mapped. It is never freed. False without memory for it or when the system
/// refuses the size: the thread then keeps the one it has.
pub fn set_handler_stack(size: usize) -> bool {
    // SAFETY: a new mapping, of which the first page is protected; a stack lies in the rest.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let size = size.next_multiple_of(16);
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let kind = libc::MAP_PRIVATE | libc::MAP_ANON;
        let map = libc::mmap(std::ptr::null_mut(), page + size, access, kind, -1, 0);
        if map == libc::MAP_FAILED {
            return false;
        }
        let mut stack: libc::stack_t = std::mem::zeroed();
        stack.ss_sp = map.byte_add(page);
        stack.ss_size = size;
        let set = libc::mprotect(map, page, libc::PROT_NONE) == 0
            && libc::sigaltstack(&stack, std::ptr::null_mut()) == 0;
        if !set {
            libc::munmap(map, page + size);
        }
        set
    }
}

/// Installs the handlers, as Core does first in `main`.
pub fn install() {
    LINES.get_or_init(|| {
        SIGNALS
            .iter()
            .map(|&sig| {
                // SAFETY: a valid string or null, copied before the next call.
                let name = unsafe {
                    let name = libc::strsignal(sig);
                    (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned())
                };
                format!("Posix Signal: {}\n", name.as_deref().unwrap_or("UNKNOWN"))
            })
            .collect()
    });
    stack(&mut [std::ptr::null_mut(); MAX_FRAMES]);
    // The first signal and two faults in its handler, and what they call.
    set_handler_stack(3 * signal_frame() + 32 * 1024);
    for &sig in SIGNALS {
        // SAFETY: an all-zero `sigaction` is valid; see `handle`.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle as extern "C" fn(c_int) as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            // A second fault in the handler comes back to it.
            sa.sa_flags = libc::SA_NODEFER;
            if matches!(sig, libc::SIGSEGV | libc::SIGBUS) {
                // A thread that overflowed has no stack left. The main thread has one from above;
                // Rust gives one to each thread it starts, 8 KiB on x86_64 Linux. That holds a
                // signal with its report, but with AVX-512 not always a fault in the handler too,
                // which then ends the process unreported. dashd sets no such stack: any overflow
                // ends it without a word.
                sa.sa_flags |= libc::SA_ONSTACK;
            }
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// An address as its offset in the program or library it lies in, with that file and the
/// function where the file names it.
fn locate(pc: *mut c_void) -> (u64, Vec<u8>, Vec<u8>) {
    let bytes = |s: *const libc::c_char| {
        if s.is_null() {
            return Vec::new();
        }
        // SAFETY: a string of a loaded file.
        unsafe { CStr::from_ptr(s) }.to_bytes().to_vec()
    };
    // SAFETY: `info` is a valid output buffer.
    unsafe {
        let mut info: libc::Dl_info = std::mem::zeroed();
        if libc::dladdr(pc, &mut info) == 0 {
            return (pc as u64, Vec::new(), Vec::new());
        }
        (
            (pc as u64).wrapping_sub(info.dli_fbase as u64),
            bytes(info.dli_fname),
            bytes(info.dli_sname),
        )
    }
}

/// The calling thread is the one that will call [`report`]. A signal its own write to a file can
/// raise, or one meant for the process, does not interrupt it.
pub fn reporter() {
    // SAFETY: an all-zero set is valid, and only this thread's mask changes.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGXFSZ, libc::SIGXCPU, libc::SIGQUIT] {
            libc::sigaddset(&mut set, sig);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    REPORTER.store(this_thread(), Ordering::SeqCst);
}

/// On the signals thread: reports the signal a handler waits with, if any. Only once: a second
/// signal during the report asks for it again.
// Core: v24.0.7 src/stacktraces.cpp:532-538 PrintCrashInfo
pub fn report(logger: &Arc<Logger>) {
    report_signal(logger, PENDING.swap(0, Ordering::SeqCst));
}

fn report_signal(logger: &Arc<Logger>, sig: c_int) {
    if REPORTED.load(Ordering::SeqCst) {
        return;
    }
    let Some(line) = index(sig).and_then(|i| LINES.get()?.get(i)) else {
        return;
    };
    let frames = FRAMES[..FRAME_COUNT.load(Ordering::SeqCst)].iter();
    let frames = frames.map(|f| locate(f.load(Ordering::SeqCst)));
    let text = crash_info_str("rdashd", &CrashInfo::with_frames(line.trim_end(), frames));
    // The log first: stderr can block.
    logger.log_crash(&String::from_utf8_lossy(&text));
    write_first_line(sig);
    write_stderr(text.strip_prefix(line.as_bytes()).unwrap_or(&text));
    REPORTED.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use dashd_node::logging::LogOptions;

    use super::*;

    /// An interrupted thread that holds the logger, which it then never gives back, does not cost
    /// the log the report, and a second signal does not repeat it.
    #[test]
    fn a_busy_logger_does_not_cost_the_report() {
        LINES.get_or_init(|| vec!["Posix Signal: Quit\n".to_owned(); SIGNALS.len()]);
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("debug.log");
        let logger = Arc::new(Logger::new());
        logger.set_options(LogOptions {
            print_to_file: true,
            file_path: file_path.clone(),
            ..LogOptions::default()
        });
        assert!(logger.start_logging());
        let (busy, is_busy) = mpsc::channel();
        let (go, may_go) = mpsc::channel::<()>();
        let may_go = std::sync::Mutex::new(may_go);
        logger.push_back_callback(move |_| {
            busy.send(()).unwrap();
            let _ = may_go.lock().unwrap().recv();
        });
        std::thread::scope(|s| {
            s.spawn(|| logger.log_printf("interrupted\n"));
            is_busy.recv().unwrap();
            for _ in 0..2 {
                report_signal(&logger, libc::SIGQUIT);
            }
            let read = || std::fs::read_to_string(&file_path).unwrap();
            for _ in 0..1000 {
                if read().contains("Posix Signal: Quit") {
                    break;
                }
                pause();
            }
            drop(go);
        });
        let log = std::fs::read_to_string(&file_path).unwrap();
        let reports: Vec<_> = log.lines().filter(|l| l.ends_with("Posix Signal: Quit")).collect();
        assert_eq!(reports.len(), 1, "{log}");
        assert!(reports[0].ends_with("Z Posix Signal: Quit"), "{log}");
    }
}
