use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long most peers must send only headers ahead of our clock before it is reported.
const REPORT_AFTER: Duration = Duration::from_secs(30);
/// Wait before the headers after our tip are asked for again. It doubles each time, up to
/// [`MAX_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(30 * 60);

/// Headers refused because their times are too far ahead of our clock. The clock is in doubt only
/// while most peers send them. The sync waits only while all do, as another one can have others.
#[derive(Default)]
pub(super) struct AheadOfClock {
    connected: HashSet<SocketAddr>,
    /// Connected peers that sent such headers, and the time from which all headers of their last
    /// reply are accepted.
    senders: HashMap<SocketAddr, u32>,
    /// Height and time of the first header of the last refused reply.
    first: (u32, u32),
    /// Since when most peers are among the senders.
    most_since: Option<Instant>,
    /// When to ask again, while all peers are among the senders.
    retry_at: Option<Instant>,
    /// When the clock reached the headers of a sender last.
    reached_at: Option<Instant>,
    retries: u32,
    is_reported: bool,
}

impl AheadOfClock {
    pub(super) fn set_connected(&mut self, peers: &[SocketAddr]) {
        self.connected = peers.iter().copied().collect();
        let connected = &self.connected;
        self.senders.retain(|peer, _| connected.contains(peer));
        self.update();
    }

    /// Notes headers of `peer`, the first of them given as height and time, that are all
    /// accepted from `valid_from`. The reply of a peer that left meanwhile says nothing.
    pub(super) fn refuse(&mut self, peer: SocketAddr, first: (u32, u32), valid_from: u32) {
        if self.connected.contains(&peer) {
            self.senders.insert(peer, valid_from);
            self.first = first;
            self.update();
        }
    }

    /// Peers not to ask next, as their headers after any tip end ahead of our clock.
    pub(super) fn senders(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.senders.keys().copied()
    }

    /// Our tip moved with a reply of which no header was refused. So the clock is right, unless most
    /// peers still say otherwise.
    pub(super) fn advance(&mut self) {
        if self.most_since.is_none() {
            self.retries = 0;
            self.is_reported = false;
        }
    }

    fn update(&mut self) {
        if self.senders.len() * 2 > self.connected.len() {
            self.most_since.get_or_insert_with(Instant::now);
        } else {
            self.most_since = None;
        }
        if self.is_everyone() {
            let wait = (FIRST_RETRY * 2u32.pow(self.retries.min(6))).min(MAX_RETRY);
            self.retry_at.get_or_insert_with(|| Instant::now() + wait);
        } else {
            self.retry_at = None;
        }
    }

    /// Whether every connected peer sends only headers ahead of our clock.
    pub(super) fn is_everyone(&self) -> bool {
        !self.connected.is_empty() && self.senders.len() == self.connected.len()
    }

    /// Whether to leave our tip's headers unrequested.
    pub(super) fn is_waiting(&self) -> bool {
        self.retry_at.is_some()
    }

    /// Forgets the senders whose headers our clock at `now` reached. Returns whether to ask again
    /// for that. One can send headers that are reached all the time, so it counts only so often.
    pub(super) fn take_reached(&mut self, now: u32) -> bool {
        if self.reached_at.is_some_and(|at| at.elapsed() < FIRST_RETRY)
            || self.senders.values().all(|from| now < *from)
        {
            return false;
        }
        self.reached_at = Some(Instant::now());
        self.senders.retain(|_, from| now < *from);
        self.update();
        true
    }

    /// Returns whether a wait is over and it is time to ask again. All peers are heard again then,
    /// or the first one asked could make the next wait begin at once.
    pub(super) fn take_retry(&mut self) -> bool {
        if self.retry_at.is_none_or(|at| Instant::now() < at) {
            return false;
        }
        self.retries += 1;
        self.senders.clear();
        self.update();
        true
    }

    /// Returns the height and time to report, once until the clock is right.
    pub(super) fn take_report(&mut self) -> Option<(u32, u32)> {
        let is_due = self.most_since.is_some_and(|since| since.elapsed() >= REPORT_AFTER);
        if !is_due || self.is_reported {
            return None;
        }
        self.is_reported = true;
        Some(self.first)
    }

    /// Lets `time` pass.
    #[cfg(test)]
    pub(super) fn pass(&mut self, time: Duration) {
        for at in
            [&mut self.most_since, &mut self.retry_at, &mut self.reached_at].into_iter().flatten()
        {
            *at = at.checked_sub(time).expect("the clock runs long enough");
        }
    }
}
