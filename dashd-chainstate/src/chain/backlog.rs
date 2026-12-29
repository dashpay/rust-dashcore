//! How far a listener's own worker is behind the chain, and V's wait for it.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use dash_consensus::BlockId;

use super::reply::{WaitError, no_wait_marked};
use super::signals::ServiceWait;

/// The most tips a worker may have open when V passes a release point. Core allows 10 callbacks,
/// and a block that comes alone brings at least two, `BlockConnected` and `UpdatedBlockTip`.
// Core: v24.0.0 src/validation.cpp:3727-3733 LimitValidationInterfaceQueue
const MAX_OPEN_TIPS: usize = 5;

/// The tips a listener has posted to its own worker and the worker has not finished.
///
/// Core runs every listener on one queue and lets the chain get at most 10 callbacks ahead of it.
/// A listener that posts to a worker of its own is done at once, so V's bound on its queue doesn't
/// see that work. Such a listener calls [`limit`](Self::limit) from its `release_point`, and V
/// waits for the worker as Core would (BL-1400).
#[expect(clippy::disallowed_types, reason = "V's wake, never a reply from V")]
pub struct TipBacklog {
    open: Mutex<Open>,
    moved: Condvar,
    ring: crossbeam_channel::Sender<()>,
    wake: crossbeam_channel::Receiver<()>,
}

#[derive(Default)]
struct Open {
    posted: u64,
    /// Each open event's number and tip, oldest first. Where another worker
    /// uses [`TipBacklog::wait_for_tip`], the listener counts and sends under one lock, so its
    /// worker takes them in this order; for the others only their number matters.
    events: VecDeque<(u64, Option<BlockId>)>,
    ended: bool,
}

/// One event being processed: it is finished when this drops, however its run ends.
pub struct OpenTip<'a>(&'a TipBacklog);

/// The worker's thread: nothing waits for the worker once this has dropped.
pub struct WorkerRun(Arc<TipBacklog>);

impl Default for TipBacklog {
    fn default() -> Self {
        let (ring, wake) = crossbeam_channel::bounded(1);
        Self {
            open: Mutex::default(),
            moved: Condvar::new(),
            ring,
            wake,
        }
    }
}

impl TipBacklog {
    fn lock(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, f: impl FnOnce(&mut Open)) {
        let drained = {
            let mut open = self.lock();
            f(&mut open);
            open.drained()
        };
        self.moved.notify_all();
        if drained {
            // A full slot already carries a ring.
            let _ = self.ring.try_send(());
        }
    }

    /// Counts an event for `tip`, which the listener is about to post.
    pub fn post(&self, tip: Option<BlockId>) {
        let mut open = self.lock();
        if open.ended {
            return;
        }
        open.posted += 1;
        let number = open.posted;
        open.events.push_back((number, tip));
    }

    /// The worker's run, which its thread keeps until it exits.
    pub fn run(self: &Arc<Self>) -> WorkerRun {
        WorkerRun(Arc::clone(self))
    }

    /// Waits until the worker has finished the last event posted for `tip` before the call, and
    /// so every one before it, or has ended. It returns at once for a tip that is finished or was
    /// never posted, so the caller must get its tips after this worker's listener has. Never
    /// called on a no-wait thread.
    pub fn wait_for_tip(&self, tip: BlockId) {
        debug_assert!(!no_wait_marked(), "a tip barrier waits on a worker");
        let mut open = self.lock();
        let Some(last) = open.events.iter().rev().find(|(_, t)| *t == Some(tip)).map(|(n, _)| *n)
        else {
            return;
        };
        while !open.ended && open.events.front().is_some_and(|(n, _)| *n <= last) {
            open = self.moved.wait(open).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// `LimitValidationInterfaceQueue` for this worker: with more than five tips open, V waits
    /// until none is (Core's whole drain), serving meanwhile. One departure: V skips its hooks
    /// while it keeps commands back for startup's `ActivateBestChain`, which this doesn't bound.
    ///
    /// # Errors
    ///
    /// V's stop, or an abort raised while it served.
    pub fn limit(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        let within = {
            let open = self.lock();
            open.ended || open.events.len() <= MAX_OPEN_TIPS
        };
        if within {
            return Ok(());
        }
        wait.wait_until(&self.wake, &mut || self.lock().drained())
    }
}

#[cfg(test)]
impl TipBacklog {
    pub(crate) fn open_tips(&self) -> usize {
        self.lock().events.len()
    }
}

impl WorkerRun {
    /// The worker has taken the oldest open event.
    pub fn take(&self) -> OpenTip<'_> {
        OpenTip(&self.0)
    }
}

impl Open {
    fn drained(&self) -> bool {
        self.ended || self.events.is_empty()
    }
}

impl Drop for OpenTip<'_> {
    fn drop(&mut self) {
        self.0.update(|open| {
            open.events.pop_front();
        });
    }
}

impl Drop for WorkerRun {
    fn drop(&mut self) {
        self.0.update(|open| open.ended = true);
    }
}
