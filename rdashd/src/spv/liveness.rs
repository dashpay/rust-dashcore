//! The backstop for a client that died and told no handler: a job on the node's scheduler, which a
//! stalled or dead SPV runtime cannot silence.

use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use dashd_node::shutdown::ShutdownState;
use dashd_node::spv_mode::SpvStart;

use super::events::RdashdEvents;
use super::panic::Fatal;
use super::{Shared, SpvClient};

pub const TICK: Duration = Duration::from_secs(1);
/// How many ticks in a row may see no new heartbeat. Ticks, not a clock: a process that was
/// suspended has missed as many ticks as beats.
const STALL_TICKS: u32 = 60;
/// How many ticks in a row may see the sync loop stopped before a handler has heard why.
const DOWN_TICKS: u32 = 10;

pub struct Liveness {
    client: Weak<SpvClient>,
    events: Arc<RdashdEvents>,
    shared: Arc<Shared>,
    fatal: Fatal,
    shutdown: Arc<ShutdownState>,
}

impl Liveness {
    pub fn new(
        ctx: &SpvStart<'_>,
        client: &Arc<SpvClient>,
        events: Arc<RdashdEvents>,
        shared: Arc<Shared>,
    ) -> Liveness {
        Liveness {
            client: Arc::downgrade(client),
            events,
            shared,
            fatal: Fatal::new(&ctx.abort),
            shutdown: Arc::clone(&ctx.shutdown),
        }
    }

    /// Aborts the node once the client is dead. The client's handle lives only under the tick
    /// lock, which shutdown takes before it consumes the client.
    pub fn tick(&self) {
        let mut ticks = self.shared.ticks.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shutdown.shutdown_requested() || self.shared.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Some(client) = self.client.upgrade() else {
            return;
        };
        let seen = Seen {
            latch: client.fail_stop().reason(),
            running: client.is_running() || self.shared.reruns.owed() > 0,
            beat: self.shared.beat.load(Ordering::SeqCst),
        };
        drop(client);
        let Some(cause) = ticks.judge(seen, || self.events.last_error()) else {
            return;
        };
        if cause == Cause::RuntimeStalled {
            self.shared.runtime_stalled.store(true, Ordering::SeqCst);
        }
        self.fatal.stopped(&cause.to_string());
    }
}

/// What one tick reads.
struct Seen {
    latch: Option<String>,
    running: bool,
    beat: u64,
}

/// What earlier ticks saw.
#[derive(Default)]
pub struct Ticks {
    /// How many ticks in a row have seen the sync loop stopped.
    down: u32,
    /// The last new heartbeat, and how many ticks have seen it since the first.
    beat: Option<(u64, u32)>,
}

#[derive(Debug, PartialEq, Eq)]
enum Cause {
    Latched(String),
    RuntimeStalled,
    LoopStopped(Option<String>),
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::Latched(reason) | Cause::LoopStopped(Some(reason)) => f.write_str(reason),
            Cause::RuntimeStalled => write!(
                f,
                "the SPV runtime made no progress for {} s",
                TICK.as_secs() * u64::from(STALL_TICKS)
            ),
            Cause::LoopStopped(None) => f.write_str("the sync loop ended"),
        }
    }
}

impl Ticks {
    /// Why the client is dead: its fail-stop latched, its runtime's heartbeat stood still for
    /// [`STALL_TICKS`], or its sync loop was stopped on two ticks in a row, or on [`DOWN_TICKS`]
    /// without a word: the loop ends before it says that the client has to run again.
    fn judge(&mut self, seen: Seen, last_error: impl FnOnce() -> Option<String>) -> Option<Cause> {
        self.down = if seen.running {
            0
        } else {
            self.down + 1
        };
        let still = match self.beat {
            Some((beat, ticks)) if beat == seen.beat => ticks + 1,
            _ => 0,
        };
        self.beat = Some((seen.beat, still));
        if let Some(reason) = seen.latch {
            return Some(Cause::Latched(reason));
        }
        if still >= STALL_TICKS {
            return Some(Cause::RuntimeStalled);
        }
        if self.down < 2 {
            return None;
        }
        let error = last_error();
        (error.is_some() || self.down >= DOWN_TICKS).then_some(Cause::LoopStopped(error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(running: bool, beat: u64) -> Seen {
        Seen {
            latch: None,
            running,
            beat,
        }
    }

    #[test]
    fn a_latch_a_stopped_loop_and_a_stalled_runtime_are_fatal() {
        let none = || None;

        let mut ticks = Ticks::default();
        assert_eq!(ticks.judge(seen(true, 1), none), None);
        let latched = Seen {
            latch: Some("a header step: disk full".to_owned()),
            ..seen(true, 2)
        };
        let cause = ticks.judge(latched, none).expect("latched");
        assert_eq!(cause.to_string(), "a header step: disk full");

        // One tick with the loop stopped may be a restart; two in a row with an error are not.
        let mut ticks = Ticks::default();
        for (running, beat) in [(false, 1), (true, 2), (false, 3)] {
            assert_eq!(ticks.judge(seen(running, beat), none), None, "{beat}");
        }
        let text = || Some("Manager task panicked".to_owned());
        let cause = ticks.judge(seen(false, 4), text).expect("still stopped");
        assert_eq!(cause.to_string(), "Manager task panicked");
        for beat in 5..12 {
            assert_eq!(ticks.judge(seen(false, beat), none), None, "{beat}");
        }
        assert_eq!(ticks.judge(seen(false, 12), none), Some(Cause::LoopStopped(None)));
        assert_eq!(Cause::LoopStopped(None).to_string(), "the sync loop ended");

        let mut ticks = Ticks::default();
        for s in 1..=60 {
            assert_eq!(ticks.judge(seen(true, 9), none), None, "{s}");
        }
        let cause = ticks.judge(seen(true, 9), none).expect("stalled");
        assert_eq!(cause.to_string(), "the SPV runtime made no progress for 60 s");
        assert_eq!(ticks.judge(seen(true, 10), none), None, "a beat ends the stall");
    }

    /// A process suspended for any time sees one late tick when it goes on, maybe before the first
    /// new heartbeat.
    #[test]
    fn a_suspended_process_has_no_stalled_runtime() {
        let mut ticks = Ticks::default();
        for beat in 1..=3 {
            assert_eq!(ticks.judge(seen(true, beat), || None), None);
        }
        assert_eq!(ticks.judge(seen(true, 3), || None), None, "the late tick");
        assert_eq!(ticks.judge(seen(true, 4), || None), None);
    }
}
