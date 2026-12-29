//! A subscriber to the events at `INFO` and above, for tests that assert a log line or act at one.

use std::fmt::{self, Write as _};
#[cfg(test)]
use std::sync::mpsc::{self, Receiver, Sender};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Event, Level, Metadata, Subscriber};

/// While it lives, an action runs at each of this thread's events with a given text.
#[must_use]
pub struct AtLine {
    _guard: DefaultGuard,
    _second: tracing::Dispatch,
}

/// Runs `act` on this thread, inside each of its events at `INFO` or above whose line has `text`,
/// so a test acts at a known point of a call it makes.
pub fn at_line(text: &'static str, act: impl Fn() + Send + Sync + 'static) -> AtLine {
    let (guard, second) = subscribe(move |line| {
        if line.contains(text) {
            act();
        }
    });
    AtLine {
        _guard: guard,
        _second: second,
    }
}

/// Hands `keep` this thread's lines until the guard drops. The second dispatcher keeps the
/// callsites' cached interest per call.
fn subscribe(keep: impl Fn(String) + Send + Sync + 'static) -> (DefaultGuard, tracing::Dispatch) {
    let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let guard = tracing::subscriber::set_default(Keep(keep));
    tracing::callsite::rebuild_interest_cache();
    (guard, second)
}

/// This thread's events at `INFO` and above until it drops, each as `LEVEL target: message`.
#[cfg(test)]
pub(crate) struct LogLines {
    sender: Sender<String>,
    lines: Receiver<String>,
    _guard: DefaultGuard,
    _second: tracing::Dispatch,
}

#[cfg(test)]
impl LogLines {
    pub(crate) fn capture() -> Self {
        let (sender, lines) = mpsc::channel();
        let (guard, second) = subscribe(send(sender.clone()));
        Self {
            sender,
            lines,
            _guard: guard,
            _second: second,
        }
    }

    /// Captures the calling thread's events too, until it ends: a runtime's `on_thread_start`, so
    /// its workers' and blocking threads' lines are kept with this thread's.
    pub(crate) fn on_each_thread(&self) -> impl Fn() + Send + Sync + 'static {
        let sender = self.sender.clone();
        move || std::mem::forget(tracing::subscriber::set_default(Keep(send(sender.clone()))))
    }

    /// The lines logged since the last take.
    pub(crate) fn take(&self) -> Vec<String> {
        self.lines.try_iter().collect()
    }
}

#[cfg(test)]
fn send(sender: Sender<String>) -> impl Fn(String) + Send + Sync + 'static {
    move |line| {
        let _ = sender.send(line);
    }
}

struct Keep<F>(F);

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }
}

impl<F: Fn(String) + Send + Sync + 'static> Subscriber for Keep<F> {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        *meta.level() <= Level::INFO
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut message = Message(format!("{} {}: ", meta.level(), meta.target()));
        event.record(&mut message);
        (self.0)(message.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
