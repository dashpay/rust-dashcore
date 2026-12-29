//! Under `-spv` every panic is fatal, whichever thread it is on: the node aborts with a
//! `*** SPV client stopped` line and exit status 1.

use std::any::Any;
use std::io::Write as _;
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dashd_node::Node;
use dashd_node::abort::NodeAbort;
use dashd_node::shutdown::EXIT_FAILURE;

static INSTALLED: AtomicBool = AtomicBool::new(false);
/// The client's end was reported.
static REPORTED: AtomicBool = AtomicBool::new(false);
/// [`after_main_panic`] runs: one more panic ends the process, on whichever thread, also one a
/// task would contain. The rest of the shutdown must not wait for what that thread owed it.
static IN_CATCH: AtomicBool = AtomicBool::new(false);

/// What ends the node when the client is dead: whoever sees it first reports it, once, with the
/// shutdown requested before anything that can block.
#[derive(Clone)]
pub struct Fatal {
    abort: Arc<NodeAbort>,
    reported: &'static AtomicBool,
}

impl Fatal {
    pub fn new(abort: &Arc<NodeAbort>) -> Fatal {
        Fatal {
            abort: Arc::clone(abort),
            reported: &REPORTED,
        }
    }

    /// One that shares no report with the process's.
    #[cfg(test)]
    pub fn alone(abort: Arc<NodeAbort>) -> Fatal {
        Fatal {
            abort,
            reported: Box::leak(Box::default()),
        }
    }

    /// Whether the client's end was reported.
    pub fn reported(&self) -> bool {
        self.reported.load(Ordering::SeqCst)
    }

    pub fn stopped(&self, cause: &str) {
        if !self.reported.swap(true, Ordering::SeqCst) {
            self.abort.abort_node_nonblocking(&format!("SPV client stopped: {cause}"));
        }
    }
}

/// Reports the first panic through `abort`, then runs the previous hook. The abort comes first, so
/// a stderr nobody reads cannot hold it back.
pub fn install(abort: &Arc<NodeAbort>) {
    let fatal = Fatal::new(abort);
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        abort_in_catch(info);
        fatal.stopped(&message(info));
        previous(info);
    }));
    INSTALLED.store(true, Ordering::SeqCst);
}

/// Ends the process on a panic in [`after_main_panic`]'s shutdown.
fn abort_in_catch(info: &PanicHookInfo<'_>) {
    if IN_CATCH.load(Ordering::SeqCst) {
        let _ = writeln!(std::io::stderr(), "*** SPV client stopped: {}", message(info));
        std::process::abort();
    }
}

fn message(info: &PanicHookInfo<'_>) -> String {
    let thread = std::thread::current();
    let at = info.location().map_or_else(|| "?".to_owned(), ToString::to_string);
    format!("panic in thread '{}' at {at}: {}", thread.name().unwrap_or("?"), text(info.payload()))
}

fn text(payload: &(dyn Any + Send)) -> &str {
    let owned = payload.downcast_ref::<String>().map(String::as_str);
    owned.or_else(|| payload.downcast_ref::<&str>().copied()).unwrap_or("?")
}

/// The main thread panicked: runs what is left of the node's shutdown and returns the exit status.
/// A panic before [`install`] has no log yet, so its line goes to stderr.
pub fn after_main_panic(node: &mut Option<Node>, payload: Box<dyn Any + Send>) -> i32 {
    IN_CATCH.store(true, Ordering::SeqCst);
    if !INSTALLED.load(Ordering::SeqCst) {
        std::panic::set_hook(Box::new(abort_in_catch));
    }
    if !REPORTED.swap(true, Ordering::SeqCst) {
        let text = text(&*payload);
        let _ = writeln!(std::io::stderr(), "*** SPV client stopped: panic: {text}");
    }
    if let Some(mut node) = node.take() {
        node.shutdown.mark_aborted();
        node.shutdown.start_shutdown();
        node.finish_spv_shutdown();
    }
    EXIT_FAILURE
}
