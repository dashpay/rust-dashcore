//! DIFF for signals: what each one does to dashd v24.0.7 and to rdashd. The exit, the pid file,
//! stderr and the debug log from the signal on must be equal. Like `tor_diff`, this test cannot
//! be skipped.
// Core: v24.0.7 src/init.cpp:528-536, :1176-1183; src/stacktraces.cpp:771-872
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;

const DEBUG: [&str; 4] = ["-debug=rpc", "-debug=http", "-debug=net", "-connect=0"];

/// A node of either binary at height 3, and where its log ended when it was ready.
struct Subject {
    node: RpcNode,
    from: usize,
    _home: tempfile::TempDir,
}

const HTTP_END: &str = "Exited http event loop";

/// How a node ended.
#[derive(Debug, PartialEq)]
struct End {
    code: Option<i32>,
    signal: Option<i32>,
    pid_file: bool,
    stderr: String,
    log: Vec<String>,
    /// For each end of the HTTP event loop, whether the server had not stopped yet. The loop's
    /// thread logs its end beside the thread that waits for it, so it has no fixed place in `log`.
    http_ends: Vec<bool>,
}

fn command(
    binary: &Path,
    home: &Path,
    datadir: &Path,
    port: u16,
    extra: &[&str],
) -> std::process::Command {
    let rpcport = format!("-rpcport={port}");
    let args = [&["-printtoconsole=0", rpcport.as_str()], &DEBUG[..], extra].concat();
    let mut cmd = regtest_on(binary, home, datadir, &args);
    without_core_file(&mut cmd);
    cmd
}

impl Subject {
    fn start(binary: &Path) -> Subject {
        Subject::start_with(binary, &[])
    }

    fn start_with(binary: &Path, extra: &[&str]) -> Subject {
        let (home, datadir) = home_and_datadir();
        let (node, port) = start_on_free_port(&datadir, free_port, |port| {
            command(binary, home.path(), &datadir, port, extra)
        });
        let node = RpcNode {
            node,
            port,
            datadir,
        };
        let mined = node.call("generatetodescriptor", r#"[3, "raw(51)"]"#);
        assert_eq!(mined.status, 200, "{}", mined.body);
        assert_eq!(node.call("syncwithvalidationinterfacequeue", "[]").result(), "null");
        let mut subject = Subject {
            node,
            from: 0,
            _home: home,
        };
        subject.from = subject.settled();
        subject
    }

    fn log(&self) -> PathBuf {
        debug_log(&self.node.datadir)
    }

    /// The log's length once it has not grown for half a second.
    fn settled(&self) -> usize {
        let (mut len, mut quiet) = (0, 0);
        wait_until("a quiet log", || {
            let now = read(&self.log()).len();
            quiet = if now == len {
                quiet + 1
            } else {
                0
            };
            len = now;
            quiet == 10
        });
        len
    }

    /// The log since the node was ready.
    fn since(&self) -> String {
        read(&self.log())[self.from..].to_owned()
    }

    fn signal(&self, sig: libc::c_int) {
        signal(self.node.node.id(), sig);
    }

    fn end(self) -> End {
        self.end_with_log().0
    }

    /// The end, and the log since the node was ready as it is in the file.
    fn end_with_log(self) -> (End, String) {
        let (log, datadir) = (self.log(), self.node.datadir.clone());
        let out = self.node.node.wait();
        let log = std::fs::read_to_string(&log).unwrap()[self.from..].to_owned();
        (End::of(&out, &datadir, &log), log)
    }
}

impl End {
    fn of(out: &std::process::Output, datadir: &Path, log: &str) -> End {
        let mut lines: Vec<_> = log.lines().filter_map(comparable).collect();
        let stopped = lines.iter().position(|l| l.ends_with("Stopped HTTP server"));
        let ends = lines.iter().enumerate().filter(|(_, l)| l.ends_with(HTTP_END));
        let http_ends = ends.map(|(at, _)| stopped.is_some_and(|stopped| at < stopped)).collect();
        lines.retain(|l| !l.ends_with(HTTP_END));
        End {
            code: out.status.code(),
            signal: out.status.signal(),
            pid_file: net(datadir).join("dashd.pid").exists(),
            stderr: stderr(out),
            log: lines,
            http_ends,
        }
    }
}

/// `line` without its time stamp and with `N` for each number of seconds or milliseconds. None
/// for a thread's end, which is logged at no fixed place, and threads are the node's own, and for
/// what only a test build logs.
fn comparable(line: &str) -> Option<String> {
    let line = line.split_once("Z ").map_or(line, |(_, rest)| rest);
    if line.ends_with(" thread exit") {
        return None;
    }
    let hooks = ["test-hooks: ", "live copy verdict: "];
    if cfg!(feature = "test-hooks") && hooks.iter().any(|h| line.starts_with(h)) {
        return None;
    }
    let mut masked = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(|c: char| c.is_ascii_digit()) {
        masked.push_str(&rest[..at]);
        rest = &rest[at..];
        let number = rest
            .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | 'e' | '-')))
            .unwrap_or(rest.len());
        let unit = rest[number..].trim_start_matches('m').strip_prefix('s');
        let time = unit.is_some_and(|u| !u.starts_with(|c: char| c.is_ascii_alphanumeric()));
        masked.push_str(if time {
            "N"
        } else {
            &rest[..number]
        });
        rest = &rest[number..];
    }
    masked.push_str(rest);
    Some(masked)
}

/// Whether `number` is as `%g` writes it: at most six significant digits, no zeros at the end.
fn is_g(number: &str) -> bool {
    let mantissa = number.split('e').next().unwrap();
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    number.parse::<f64>().is_ok()
        && digits.trim_start_matches('0').len() <= 6
        && !(mantissa.contains('.') && mantissa.ends_with('0'))
}

/// What `run` returns for dashd and for rdashd, at the same time.
fn both<T: Send>(run: impl Fn(&Path) -> T + Sync) -> [T; 2] {
    let dashd = require_dashd();
    std::thread::scope(|s| {
        let core = s.spawn(|| run(&dashd));
        let ours = run(Path::new(RDASHD));
        [core.join().unwrap(), ours]
    })
}

/// The first result of `run`, which gives none when the node was faster than the test or its port
/// was taken.
fn attempt<T>(run: impl Fn() -> Option<T>) -> T {
    (0..20).find_map(|_| run()).expect("one of twenty runs gave a result")
}

/// Waits for `done` in steps shorter than what the test wants to hit.
fn soon(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[track_caller]
fn assert_same(what: &str, [core, ours]: [End; 2]) -> End {
    assert_eq!(ours, core, "{what}: rdashd (left) and dashd (right)");
    core
}

/// Whether the exit was a stop's: 0, no pid file, no error and the whole shutdown logged.
#[track_caller]
fn assert_stopped(what: &str, end: &End) {
    assert_eq!((end.code, end.pid_file, end.stderr.as_str()), (Some(0), false, ""), "{what}");
    assert_eq!(end.log.last().map(String::as_str), Some("Shutdown: done"), "{what}: {end:?}");
    assert_eq!(end.http_ends, [true], "{what}: {end:?}");
    let pair = "FlushStateToDisk: write evodb cache to disk started";
    assert_eq!(end.log.iter().filter(|l| *l == pair).count(), 2, "{what}: {end:?}");
}

#[test]
fn sigterm_and_sigint_stop_the_node() {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        let ends = both(|binary| {
            let node = Subject::start(binary);
            node.signal(sig);
            let (end, log) = node.end_with_log();
            let dumped = log.lines().find(|l| l.contains("Dumped mempool: ")).expect("a dump");
            let (_, times) = dumped.split_once("Dumped mempool: ").unwrap();
            for time in times.split(", ").map(|t| t.split_once("s to ").unwrap().0) {
                assert!(is_g(time), "{dumped}");
            }
            end
        });
        assert_stopped(&format!("signal {sig}"), &assert_same(&format!("signal {sig}"), ends));
    }
}

/// A stop's second flush has nothing to write, and logs each of its timers and the coins' commit.
#[test]
fn the_second_flush_of_a_stop_logs_its_empty_commits() {
    let flush = both(|binary| {
        let node = Subject::start_with(binary, &["-debug=bench", "-debug=coindb"]);
        node.signal(libc::SIGTERM);
        let lines = node.end().log;
        let begins = |l: &String| l.ends_with("write block and undo data to disk started");
        assert_eq!(lines.iter().filter(|l| begins(l)).count(), 2, "{lines:?}");
        let second = lines.iter().rposition(begins).unwrap();
        let of_flush = |l: &&String| l.contains("FlushStateToDisk: ") || l.contains("[coindb] ");
        lines[second..].iter().filter(of_flush).cloned().collect::<Vec<_>>()
    });
    let [core, ours] = &flush;
    assert_eq!(ours, core);
    assert_eq!(core.len(), 10, "four timers and the commit's two lines: {core:?}");
}

/// A start that fails before, while and after the servers start logs their whole stop, whether or
/// not there is one to stop.
#[test]
fn a_failed_start_logs_the_servers_stop() {
    for (extra, len) in [
        (["-server=0", "-sporkaddr=bad"], 7),
        (["-rpcallowip=1.2.3.4/33", "-server"], 8),
        (["-rpcauth=bad", "-server"], 10),
    ] {
        let run = |binary: &Path| {
            let (home, datadir) = home_and_datadir();
            let out = output(command(binary, home.path(), &datadir, free_port(), &extra));
            assert_eq!(out.status.code(), Some(1), "{extra:?}: {}", stderr(&out));
            assert!(!net(&datadir).join(".cookie").exists(), "{extra:?}");
            let log = read(&debug_log(&datadir));
            if log.contains("Unable to bind any endpoint for RPC server") {
                return None;
            }
            let lines: Vec<_> = log.lines().filter_map(comparable).collect();
            let from = lines.iter().position(|l| l == "[http] Interrupting HTTP server");
            let of_servers = |l: &&String| l.starts_with("[http] ") || l.starts_with("[rpc] ");
            let from = from.unwrap_or_else(|| panic!("{extra:?}: {log}"));
            Some(lines[from..].iter().filter(of_servers).cloned().collect::<Vec<_>>())
        };
        let [core, ours] = both(|binary| attempt(|| run(binary)));
        assert_eq!(ours, core, "{extra:?}");
        assert_eq!(core.len(), len, "{extra:?}: {core:?}");
    }
}

/// A second stop, at once or during the shutdown, changes nothing, and nor does a SIGHUP there.
#[test]
fn a_second_signal_does_not_disturb_the_shutdown() {
    let at_once = both(|binary| {
        let node = Subject::start(binary);
        node.signal(libc::SIGTERM);
        node.signal(libc::SIGINT);
        node.end()
    });
    assert_stopped("at once", &assert_same("at once", at_once));
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let ends = both(|binary| {
            attempt(|| {
                let node = Subject::start(binary);
                node.signal(libc::SIGTERM);
                soon("the shutdown", || node.since().contains("PrepareShutdown: In progress..."));
                node.signal(sig);
                let in_time = !node.since().contains("Shutdown: done");
                let end = node.end();
                in_time.then_some(end)
            })
        });
        let what = format!("signal {sig} in the shutdown");
        assert_stopped(&what, &assert_same(&what, ends));
    }
}

/// SIGHUP reopens the debug log: a renamed one stays as it was, the next line starts a new one.
/// Without the rename it goes on in the same file. SIGPIPE is ignored.
#[test]
fn sighup_reopens_the_log_and_sigpipe_does_nothing() {
    let ends = both(|binary| {
        let mut node = Subject::start(binary);
        node.signal(libc::SIGPIPE);
        node.signal(libc::SIGHUP);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(node.settled(), node.from, "neither logs a line");
        assert_eq!(node.node.call("uptime", "[]").status, 200);
        assert!(node.settled() > node.from, "the log goes on");

        let old = node.log().with_extension("log.1");
        std::fs::rename(node.log(), &old).unwrap();
        let renamed = read(&old);
        node.signal(libc::SIGHUP);
        wait_until("a new log", || {
            assert_eq!(node.node.call("uptime", "[]").status, 200);
            node.log().exists()
        });
        let mode = std::fs::metadata(node.log()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        node.settled();
        let before = read(&old);
        assert!(before.starts_with(&renamed));
        assert_eq!(node.node.call("uptime", "[]").status, 200);
        node.from = node.settled();
        assert_eq!(read(&old), before, "the renamed log is closed");
        node.signal(libc::SIGTERM);
        node.end()
    });
    assert_stopped("after SIGHUP", &assert_same("after SIGHUP", ends));
}

/// A stop during init: exit 1.
#[test]
fn sigterm_during_init_ends_with_a_failure() {
    let ends = both(|binary| {
        attempt(|| {
            let (home, datadir) = home_and_datadir();
            let log = debug_log(&datadir);
            let node = Running::spawn(
                command(binary, home.path(), &datadir, free_port(), &[]),
                log.clone(),
            );
            soon("the first line", || read(&log).contains(" version v"));
            let out = node.stop(libc::SIGTERM);
            let log = std::fs::read_to_string(&log).unwrap();
            let end = End::of(&out, &datadir, &log);
            let end = (end.code, end.signal, end.pid_file, end.stderr, end.log.last().cloned());
            let lost_port = log.contains("Unable to bind");
            (!lost_port && !log.contains("Done loading")).then_some(end)
        })
    });
    let [core, ours] = ends;
    assert_eq!(ours, core);
    assert_eq!(core, (Some(1), None, false, String::new(), Some("Shutdown: done".to_owned())));
}

/// Whether `line` is frame `n` of a crash report: `   3#: (0x…) file - function`.
fn is_frame(n: usize, line: &str) -> bool {
    let frame = line.strip_prefix(&format!("  {n:2}#: (0x")).and_then(|l| l.split_once(") "));
    frame.is_some_and(|(address, place)| {
        u64::from_str_radix(address, 16).is_ok() && place.contains(" - ")
    })
}

/// A signal that dumps core is reported on stderr and in the log, and the process aborts.
#[test]
fn a_crash_signal_is_reported_and_aborts() {
    let signals = [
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
    ];
    std::thread::scope(|s| {
        for sig in signals {
            s.spawn(move || {
                let ends = both(|binary| {
                    let node = Subject::start(binary);
                    node.signal(sig);
                    node.end_with_log()
                });
                let signals = ends.map(|(end, log)| {
                    let what = format!("signal {sig}: {end:?}");
                    assert_eq!((end.code, end.signal), (None, Some(libc::SIGABRT)), "{what}");
                    assert!(end.pid_file, "{what}");
                    let (_, logged) = log.split_once("Z ").expect(&what);
                    assert_eq!(logged.trim_end(), end.stderr.trim_end(), "{what}");
                    let mut lines = logged.trim_end().lines();
                    let first = lines.next().unwrap().to_owned();
                    let frames: Vec<_> = lines.collect();
                    assert!(!frames.is_empty(), "{what}");
                    assert!(frames.iter().enumerate().all(|(n, l)| is_frame(n, l)), "{what}");
                    first
                });
                assert!(signals[0].starts_with("Posix Signal: "), "{signals:?}");
                assert_eq!(signals[1], signals[0]);
            });
        }
    });
}

/// A stderr nobody reads or that is closed cannot keep a crashed node from ending, and the log
/// has the report.
#[test]
fn a_crash_ends_whatever_stderr_does() {
    for full in [true, false] {
        let (_home, _reader, status, log) = attempt(|| {
            let (home, datadir) = home_and_datadir();
            let log = debug_log(&datadir);
            let mut cmd = command(Path::new(RDASHD), home.path(), &datadir, free_port(), &[]);
            let reader = if full {
                let (reader, writer) = full_pipe();
                cmd.stderr(writer);
                Some(reader)
            } else {
                cmd.stderr(std::io::pipe().unwrap().1);
                None
            };
            let mut node = cmd.spawn().unwrap();
            drop(cmd);
            let mut status = None;
            soon("the end of init", || {
                status = node.try_wait().unwrap();
                status.is_some() || read(&log).contains("Done loading")
            });
            if status.is_some() {
                assert!(read(&log).contains("Unable to bind"), "{}", read(&log));
                return None;
            }
            signal(node.id(), libc::SIGQUIT);
            Some((home, reader, node.wait().unwrap(), read(&log)))
        });
        assert_eq!(status.signal(), Some(libc::SIGABRT), "full: {full}");
        assert!(log.contains(" Posix Signal: Quit"), "full: {full}: {log}");
    }
}

/// The other signals that end a process do so without a word.
#[test]
fn a_signal_without_a_handler_ends_the_process() {
    let signals = [libc::SIGUSR1, libc::SIGUSR2, libc::SIGALRM, libc::SIGVTALRM, libc::SIGPROF];
    std::thread::scope(|s| {
        for sig in signals {
            s.spawn(move || {
                let ends = both(|binary| {
                    let node = Subject::start(binary);
                    node.signal(sig);
                    node.end()
                });
                let end = assert_same(&format!("signal {sig}"), ends);
                assert_eq!((end.code, end.signal, end.pid_file), (None, Some(sig), true));
                assert_eq!((end.stderr.as_str(), end.log.len()), ("", 0));
            });
        }
    });
}
