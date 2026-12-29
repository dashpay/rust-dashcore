//! `AbortNode` (`shutdown.cpp`) for the node's crates: [`NodeAbort`] is the one sink every
//! crate's abort seam takes, CH2's store and CH1-node's V alike (DEC-201 Q2), through the one
//! `dash_kv` trait (BL-109, SB10 Q4).

use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use dashd_chainstate::store::AbortSink;
use dashd_chainstate::store::CoreAbortSink;

use crate::logging::TryLog;
use crate::shutdown::ShutdownState;
use crate::ui::Ui;
use crate::warnings::Warnings;

/// Core's default `AbortNode` user message.
pub const DEFAULT_ABORT_USER_MESSAGE: &str =
    "A fatal internal error occurred, see debug.log for details";

/// An `AbortNode`'s messages: the log's, and the user's (`None`: Core's default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub log: String,
    pub user: Option<String>,
}

/// Core's `AbortNode`, plus CH2's coins-read failure.
pub struct NodeAbort {
    core: CoreAbortSink,
    /// Every `AbortNode`, in report order.
    reported: Mutex<Vec<Report>>,
    ui: Arc<Ui>,
    shutdown: Arc<ShutdownState>,
    /// The lines [`abort_node_nonblocking`](Self::abort_node_nonblocking) could not log.
    kept: Mutex<Vec<String>>,
}

impl NodeAbort {
    pub fn new(ui: Arc<Ui>, warnings: Arc<Warnings>, shutdown: Arc<ShutdownState>) -> NodeAbort {
        let logger = Arc::clone(ui.logger());
        let (abort_ui, abort_shutdown) = (Arc::clone(&ui), Arc::clone(&shutdown));
        let core = CoreAbortSink::new(
            move |line| logger.log_printf(&format!("{line}\n")),
            move |log_msg, user_msg| {
                abort_node(&abort_ui, &warnings, &abort_shutdown, log_msg, user_msg)
            },
        );
        NodeAbort {
            core,
            reported: Mutex::new(Vec::new()),
            ui,
            shutdown,
            kept: Mutex::new(Vec::new()),
        }
    }

    /// `AbortNode` for a panic hook, whose thread may hold the logger: the exit status and the
    /// shutdown request come first, so they do not depend on the report, which waits a limited
    /// time for the logger. A line no output took goes to stderr at once; one the logger was too
    /// busy for goes to the log too, at an SPV shutdown's [`log_kept`](Self::log_kept). It sets no
    /// misc warning and adds no [`report`](Self::report).
    pub fn abort_node_nonblocking(&self, log_msg: &str) {
        self.shutdown.mark_aborted();
        self.shutdown.start_shutdown();
        let user = dash_args::init::noui_error_line(DEFAULT_ABORT_USER_MESSAGE);
        for (line, to_stderr) in [(format!("*** {log_msg}\n"), false), (user, true)] {
            let logged = self.ui.logger().try_log_printf(&line);
            if to_stderr || logged != TryLog::Written {
                self.ui.print_stderr(&line);
            }
            if logged == TryLog::Busy {
                self.kept().push(line);
            }
        }
    }

    /// Logs the lines [`abort_node_nonblocking`](Self::abort_node_nonblocking) kept, once the
    /// logger can be waited for. A panic in the logger keeps the line it was given and the rest.
    pub fn log_kept(&self) {
        loop {
            let Some(line) = self.kept().first().cloned() else {
                return;
            };
            self.ui.logger().log_printf(&line);
            self.kept().remove(0);
        }
    }

    fn kept(&self) -> MutexGuard<'_, Vec<String>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many `AbortNode`s have been reported.
    pub fn reports(&self) -> usize {
        self.reported.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Report `n` (from 0), if made. Its log message is Core's `state.ToString()` after
    /// `AbortNode(state, msg)`, which `ForceFlushStateToDisk`'s failure line shows.
    // Core: validation.cpp:2245-2249, :3132
    pub fn report(&self, n: usize) -> Option<Report> {
        self.reported.lock().unwrap_or_else(PoisonError::into_inner).get(n).cloned()
    }
}

/// Core's `AbortNode`: the misc warning, `*** <msg>` in the log, the user message as an
/// `InitError`, exit status 1, and a shutdown request. The shutdown still flushes (DEC-241).
/// Core's report cannot unwind; if ours panics, the status and the request are still made, after
/// it as in Core, and then the panic goes on (BL-727).
// Core: shutdown.cpp:27-37
fn abort_node(
    ui: &Ui,
    warnings: &Warnings,
    shutdown: &ShutdownState,
    log_msg: &str,
    user_msg: Option<&str>,
) {
    // The log is gone with the test's directory when a failure is looked at.
    #[cfg(test)]
    eprintln!("The node stops itself: {log_msg}");
    let report = panic::catch_unwind(AssertUnwindSafe(|| {
        warnings.set_misc_warning(log_msg);
        ui.logger().log_printf(&format!("*** {log_msg}\n"));
        ui.init_error(user_msg.filter(|m| !m.is_empty()).unwrap_or(DEFAULT_ABORT_USER_MESSAGE));
    }));
    shutdown.mark_aborted();
    shutdown.start_shutdown();
    if let Err(p) = report {
        panic::resume_unwind(p);
    }
}

impl AbortSink for NodeAbort {
    fn abort_node(&self, log_msg: &str, user_msg: Option<&str>) {
        let report = Report {
            log: log_msg.to_owned(),
            user: user_msg.map(str::to_owned),
        };
        self.reported.lock().unwrap_or_else(PoisonError::into_inner).push(report);
        self.core.abort_node(log_msg, user_msg);
    }

    /// CH2's: two lines and `abort()`, with no shutdown.
    fn read_failed(&self, what: &str) {
        self.core.read_failed(what);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::logging::Logger;

    #[test]
    fn abort_node_warns_logs_errors_and_requests_a_shutdown() {
        let logger = Arc::new(Logger::new());
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
        assert!(logger.start_logging());
        let stderr = Arc::new(Mutex::new(String::new()));
        let err = Arc::clone(&stderr);
        let ui = Arc::new(Ui::with_stderr(
            Arc::clone(&logger),
            Box::new(move |s| err.lock().unwrap().push_str(s)),
        ));
        let warnings = Arc::new(Warnings::new());
        let shutdown = Arc::new(ShutdownState::new());
        let abort = NodeAbort::new(ui, Arc::clone(&warnings), Arc::clone(&shutdown));

        AbortSink::abort_node(&abort, "Failed to write block", None);
        assert_eq!(warnings.get_warnings(false), "Failed to write block");
        assert!(shutdown.shutdown_requested() && shutdown.aborted());
        assert_eq!(shutdown.exit_status(), 1);
        AbortSink::abort_node(&abort, "Disk full", Some("Disk space is too low!"));
        // V's sink is the same `AbortNode`: it passes no user message, so Core's default shows.
        let v: &dyn dashd_chainstate::chain::AbortSink = &abort;
        v.abort_node("Failed to read block", None);
        let lines = lines.lock().unwrap();
        let lines: Vec<_> = lines.iter().map(|l| l.split_once("Z ").unwrap().1).collect();
        assert_eq!(
            lines,
            [
                "*** Failed to write block\n",
                "Error: A fatal internal error occurred, see debug.log for details\n",
                "*** Disk full\n",
                "Error: Disk space is too low!\n",
                "*** Failed to read block\n",
                "Error: A fatal internal error occurred, see debug.log for details\n",
            ]
        );
        assert_eq!(
            *stderr.lock().unwrap(),
            "Error: A fatal internal error occurred, see debug.log for details\n\
             Error: Disk space is too low!\n\
             Error: A fatal internal error occurred, see debug.log for details\n"
        );
    }

    /// A report that panics (a stderr sink on a closed pipe, BL-722's old one) still leaves exit
    /// status 1 and a shutdown request, made after the report as in Core, then the panic goes on to
    /// the caller (BL-727).
    #[test]
    fn a_panicking_report_still_records_the_failure_status_and_the_shutdown() {
        let logger = Arc::new(Logger::new());
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
        assert!(logger.start_logging());
        let shutdown = Arc::new(ShutdownState::new());
        let at_report = Arc::clone(&shutdown);
        let ui = Arc::new(Ui::with_stderr(
            Arc::clone(&logger),
            Box::new(move |_| {
                assert!(!at_report.aborted() && !at_report.shutdown_requested());
                panic!("stderr closed")
            }),
        ));
        let warnings = Arc::new(Warnings::new());
        let abort = NodeAbort::new(ui, Arc::clone(&warnings), Arc::clone(&shutdown));

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            AbortSink::abort_node(&abort, "Failed to write block", None)
        }));
        let payload = unwound.expect_err("the report's panic reaches the caller");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"stderr closed"));
        assert!(shutdown.aborted());
        assert_eq!(shutdown.exit_status(), 1);
        assert!(shutdown.shutdown_requested());
        assert_eq!(warnings.get_warnings(false), "Failed to write block");
        assert_eq!(abort.reports(), 1);
        let lines = lines.lock().unwrap();
        let lines: Vec<_> = lines.iter().map(|l| l.split_once("Z ").unwrap().1).collect();
        assert_eq!(
            lines,
            [
                "*** Failed to write block\n",
                "Error: A fatal internal error occurred, see debug.log for details\n",
            ]
        );
    }

    /// `abort_node_nonblocking` marks the abort and requests the shutdown. Its lines are in the
    /// log when it returns, or, with the logger held, on stderr until `log_kept`.
    #[test]
    fn a_nonblocking_abort_never_waits_for_the_logger() {
        let logger = Arc::new(Logger::new());
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
        assert!(logger.start_logging());
        let stderr = Arc::new(Mutex::new(String::new()));
        let err = Arc::clone(&stderr);
        let ui = Arc::new(Ui::with_stderr(
            Arc::clone(&logger),
            Box::new(move |s| err.lock().unwrap().push_str(s)),
        ));
        let shutdown = Arc::new(ShutdownState::new());
        let abort = Arc::new(NodeAbort::new(ui, Arc::new(Warnings::new()), Arc::clone(&shutdown)));
        let user = format!("Error: {DEFAULT_ABORT_USER_MESSAGE}\n");
        let logged = |line: &str| lines.lock().unwrap().iter().filter(|l| l.contains(line)).count();

        abort.abort_node_nonblocking("first");
        assert!(shutdown.shutdown_requested() && shutdown.aborted());
        assert_eq!((logged("*** first\n"), logged(&user)), (1, 1));
        assert_eq!(*stderr.lock().unwrap(), user);

        // A panicking log callback holds the logger, as a panicking caller of the logger does.
        stderr.lock().unwrap().clear();
        let inner = Arc::clone(&abort);
        let id = logger.push_back_callback(move |s| {
            if s.contains("trigger") {
                inner.abort_node_nonblocking("second");
            }
        });
        logger.log_printf("trigger\n");
        logger.delete_callback(id);
        assert_eq!(logged("*** second\n"), 0);
        assert_eq!(*stderr.lock().unwrap(), format!("*** second\n{user}"));
        let fails = AtomicBool::new(true);
        let id = logger.push_back_callback(move |_| {
            assert!(!fails.swap(false, Ordering::SeqCst), "injected");
        });
        assert!(panic::catch_unwind(AssertUnwindSafe(|| abort.log_kept())).is_err());
        logger.delete_callback(id);
        lines.lock().unwrap().clear();
        abort.log_kept();
        abort.log_kept();
        assert_eq!((logged("*** second\n"), logged(&user)), (1, 1));
    }

    /// The shutdown is requested before the report, so a stderr that blocks or panics cannot keep
    /// it back.
    #[test]
    fn a_nonblocking_abort_requests_the_shutdown_before_its_report() {
        let logger = Arc::new(Logger::new());
        assert!(logger.start_logging());
        let shutdown = Arc::new(ShutdownState::new());
        let at_report = Arc::clone(&shutdown);
        let ui = Arc::new(Ui::with_stderr(
            logger,
            Box::new(move |_| {
                assert!(at_report.aborted() && at_report.shutdown_requested());
            }),
        ));
        let abort = NodeAbort::new(ui, Arc::new(Warnings::new()), Arc::clone(&shutdown));
        abort.abort_node_nonblocking("first");
        assert_eq!(shutdown.exit_status(), 1);
    }

    /// Before logging starts, and with every output off, both lines go to stderr. Logging's start
    /// writes the earlier ones.
    #[test]
    fn a_nonblocking_abort_no_output_takes_goes_to_stderr() {
        let logger = Arc::new(Logger::new());
        let stderr = Arc::new(Mutex::new(String::new()));
        let err = Arc::clone(&stderr);
        let ui = Arc::new(Ui::with_stderr(
            Arc::clone(&logger),
            Box::new(move |s| err.lock().unwrap().push_str(s)),
        ));
        let abort = NodeAbort::new(ui, Arc::new(Warnings::new()), Arc::new(ShutdownState::new()));
        let user = format!("Error: {DEFAULT_ABORT_USER_MESSAGE}\n");

        abort.abort_node_nonblocking("early");
        assert_eq!(*stderr.lock().unwrap(), format!("*** early\n{user}"));
        let lines = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&lines);
        let id = logger.push_back_callback(move |s| sink.lock().unwrap().push_str(s));
        assert!(logger.start_logging());
        assert_eq!(lines.lock().unwrap().matches("*** early\n").count(), 1);

        logger.delete_callback(id);
        stderr.lock().unwrap().clear();
        abort.abort_node_nonblocking("late");
        assert_eq!(*stderr.lock().unwrap(), format!("*** late\n{user}"));
        assert!(abort.kept().is_empty());
    }
}
