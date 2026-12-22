//! Decides which peer or height is checked when, and what a peer pays for a wrong filter.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::audit::AuditOutcome;
use crate::error::SyncResult;

/// Filters stored since a peer was last checked that start a check during sync. Later it is
/// checked whenever the tip changed.
const CHECK_INTERVAL: u32 = 10_000;
/// How long the tip must stay the same before the peers are asked about it. One without the block
/// yet closes the connection.
pub(super) const CHECK_DELAY: Duration = Duration::from_secs(15);
/// Wait before a peer is checked again that did not answer. It doubles each time.
const CHECK_RETRY: Duration = Duration::from_secs(60);
const MAX_CHECK_RETRY: Duration = Duration::from_secs(60 * 60);
/// Shortest time between two checks because of a filter that did not match.
const MISMATCH_INTERVAL: Duration = Duration::from_secs(5);
/// How often a peer may not show what it claims to have, with less than [`STRIKE_MEMORY`] between
/// two times.
const MAX_STRIKES: u32 = 3;
const STRIKE_MEMORY: Duration = Duration::from_secs(60 * 60);

/// How often each peer did not show what it claims to have, and when it last did not.
pub(crate) type Strikes = Arc<Mutex<HashMap<SocketAddr, (u32, Instant)>>>;

/// Counts a strike against `peer`. Returns whether that was the last one it had.
pub(super) fn strike(strikes: &mut HashMap<SocketAddr, (u32, Instant)>, peer: SocketAddr) -> bool {
    strikes.retain(|_, (_, last)| last.elapsed() < STRIKE_MEMORY);
    let (count, last) = strikes.entry(peer).or_insert((0, Instant::now()));
    *count += 1;
    *last = Instant::now();
    *count >= MAX_STRIKES
}

/// Whether `peer` had its last strike and not all `peers` did. None are known while they still
/// come and go.
pub(super) fn is_distrusted(
    strikes: &HashMap<SocketAddr, (u32, Instant)>,
    peer: SocketAddr,
    peers: &HashSet<SocketAddr>,
) -> bool {
    let is_out = |peer| {
        strikes
            .get(peer)
            .is_some_and(|(count, last)| *count >= MAX_STRIKES && last.elapsed() < STRIKE_MEMORY)
    };
    is_out(&peer) && (peers.is_empty() || !peers.iter().all(is_out))
}

/// Takes all strikes of `peer` at once.
pub(super) fn strike_out(strikes: &mut HashMap<SocketAddr, (u32, Instant)>, peer: SocketAddr) {
    strikes.insert(peer, (MAX_STRIKES, Instant::now()));
}

/// What a check is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Check {
    /// The filters of a peer between two heights.
    Peer {
        peer: SocketAddr,
        from: u32,
        to: u32,
        /// Lowest stored filter when it began.
        start: u32,
    },
    /// The filter header at a height a filter of a peer does not match.
    Height {
        height: u32,
        sender: SocketAddr,
    },
}

#[derive(Default)]
struct Standing {
    /// Highest height up to which the stored filters were compared with those of the peer.
    checked: Option<u32>,
    is_running: bool,
    /// When it may be checked again, and the wait before that.
    retry: Option<(Instant, Duration)>,
}

#[derive(Default)]
pub(super) struct Checks {
    peers: HashMap<SocketAddr, Standing>,
    /// When a peer last came or went.
    peers_since: Option<Instant>,
    pub(super) running: JoinSet<(Check, SyncResult<AuditOutcome>)>,
    /// Lowest and highest stored filter, and when the highest was first seen.
    stored: Option<(u32, u32, Instant)>,
    /// The first filter of each peer that did not match and is not looked into yet.
    pub(super) mismatches: VecDeque<(SocketAddr, u32)>,
    is_height_running: bool,
    next_height: Option<Instant>,
}

impl Checks {
    pub(super) fn set_peers(&mut self, peers: &[SocketAddr]) {
        if self.peers() != peers.iter().copied().collect() {
            self.peers_since = Some(Instant::now());
        }
        self.peers.retain(|peer, _| peers.contains(peer));
        self.mismatches.retain(|(peer, _)| peers.contains(peer));
        for peer in peers {
            self.peers.entry(*peer).or_default();
        }
    }

    /// The peers, once they were the same for a while.
    pub(super) fn settled_peers(&self) -> Option<HashSet<SocketAddr>> {
        let since = self.peers_since?;
        (!self.peers.is_empty() && since.elapsed() >= CHECK_DELAY).then(|| self.peers())
    }

    /// Lets every check start again, after one was lost.
    pub(super) fn forget_running(&mut self) {
        self.is_height_running = false;
        self.peers.values_mut().for_each(|standing| standing.is_running = false);
    }

    pub(super) fn peers(&self) -> HashSet<SocketAddr> {
        self.peers.keys().copied().collect()
    }

    /// Has the filter header at `height` looked into, which a filter of `peer` does not match.
    pub(super) fn suspect(&mut self, peer: SocketAddr, height: u32) {
        if self.mismatches.iter().all(|(other, _)| *other != peer) {
            self.mismatches.push_back((peer, height));
        }
    }

    /// Returns the checks to start now. `stored` are the lowest and the highest height with a
    /// stored filter.
    pub(super) fn due(&mut self, stored: Option<(u32, u32)>) -> Vec<Check> {
        let now = Instant::now();
        let mut due = Vec::new();
        if !self.is_height_running && self.next_height.is_none_or(|next| next <= now) {
            if let Some((sender, height)) = self.mismatches.pop_front() {
                self.is_height_running = true;
                self.next_height = Some(now + MISMATCH_INTERVAL);
                due.push(Check::Height {
                    height,
                    sender,
                });
            }
        }

        let Some((start, tip)) = stored else {
            return due;
        };
        let known = self.stored.filter(|(known, ..)| *known == start);
        if known.is_none() {
            // Older filters came below, which no peer was compared with.
            self.peers.values_mut().for_each(|standing| standing.checked = None);
        }
        let since = known.filter(|(_, known, _)| *known == tip).map_or(now, |(.., since)| since);
        self.stored = Some((start, tip, since));
        for (&peer, standing) in &mut self.peers {
            let from = standing.checked.map_or(start, |checked| checked + 1);
            let is_ready = !standing.is_running
                && standing.retry.is_none_or(|(at, _)| at <= now)
                && (now >= since + CHECK_DELAY || (tip + 1).saturating_sub(from) >= CHECK_INTERVAL);
            if from <= tip && is_ready {
                standing.is_running = true;
                due.push(Check::Peer {
                    peer,
                    from,
                    to: tip,
                    start,
                });
            }
        }
        due
    }

    /// Records the outcome of a check, `None` if it failed.
    pub(super) fn finish(&mut self, check: Check, outcome: Option<&AuditOutcome>) {
        let Check::Peer {
            peer,
            to,
            start,
            ..
        } = check
        else {
            self.is_height_running = false;
            return;
        };
        let Some(standing) = self.peers.get_mut(&peer) else {
            return;
        };
        standing.is_running = false;
        if self.stored.is_none_or(|(now, ..)| now != start) {
            // Filters came below that it did not compare.
            return;
        }
        let Some(checked) = outcome.and_then(|outcome| outcome.checked) else {
            let wait = standing.retry.map_or(CHECK_RETRY, |(_, wait)| wait * 2);
            let wait = wait.min(MAX_CHECK_RETRY);
            standing.retry = Some((Instant::now() + wait, wait));
            return;
        };
        standing.checked = Some(checked);
        // A check that does not get to the end is a costly one, so it goes on slowly.
        standing.retry = (checked < to).then(|| (Instant::now() + CHECK_RETRY, CHECK_RETRY));
    }
}

#[cfg(test)]
mod tests {
    use tokio::time;

    use super::*;
    use crate::test_utils::test_socket_address;

    /// Runs the checks that are due with `filters` stored, all of which find nothing. Returns
    /// who was checked and the height each check began at.
    fn run(checks: &mut Checks, filters: (u32, u32)) -> Vec<(SocketAddr, u32)> {
        let mut checked: Vec<_> = checks
            .due(Some(filters))
            .into_iter()
            .map(|check| {
                let (peer, from) = match check {
                    Check::Peer {
                        peer,
                        from,
                        ..
                    } => (peer, from),
                    Check::Height {
                        height,
                        sender,
                    } => (sender, height),
                };
                let outcome = AuditOutcome {
                    checked: Some(filters.1),
                    ..AuditOutcome::default()
                };
                checks.finish(check, Some(&outcome));
                (peer, from)
            })
            .collect();
        checked.sort_unstable();
        checked
    }

    /// Each peer is checked once per tip, a while after it is stored or after many filters, and
    /// only from where the last check ended.
    #[tokio::test(start_paused = true)]
    async fn each_peer_is_checked_once() {
        let (a, b) = (test_socket_address(1), test_socket_address(2));
        let mut checks = Checks::default();
        checks.set_peers(&[a]);
        assert_eq!(run(&mut checks, (5, 100)), [], "the tip is new");
        time::advance(CHECK_DELAY).await;
        assert_eq!(run(&mut checks, (5, 100)), [(a, 5)]);
        assert_eq!(run(&mut checks, (5, 100)), []);
        checks.set_peers(&[a, b]);
        assert_eq!(run(&mut checks, (5, 100)), [(b, 5)]);
        let many = 100 + CHECK_INTERVAL;
        assert_eq!(run(&mut checks, (5, many)), [(a, 101), (b, 101)], "many are not checked");
        assert_eq!(run(&mut checks, (0, many)), [(a, 0), (b, 0)], "older ones were stored");
    }

    /// A peer that does not answer is asked less and less often. One with many differences goes on
    /// after a while, from where it stopped, and holds up no other.
    #[tokio::test(start_paused = true)]
    async fn a_slow_or_costly_peer_waits() {
        let (a, b) = (test_socket_address(1), test_socket_address(2));
        let mut checks = Checks::default();
        checks.set_peers(&[a]);
        checks.due(Some((0, 100)));
        time::advance(CHECK_DELAY).await;
        for wait in [CHECK_RETRY, CHECK_RETRY * 2, CHECK_RETRY * 4] {
            let due = checks.due(Some((0, 100)));
            assert_eq!(due.len(), 1);
            assert_eq!(checks.due(Some((0, 100))), [], "it is running");
            checks.finish(due[0], Some(&AuditOutcome::default()));
            time::advance(wait - Duration::from_secs(1)).await;
            assert_eq!(checks.due(Some((0, 100))), []);
            time::advance(Duration::from_secs(1)).await;
        }

        let due = checks.due(Some((0, 100)));
        let costly = AuditOutcome {
            checked: Some(40),
            ..AuditOutcome::default()
        };
        checks.finish(due[0], Some(&costly));
        checks.set_peers(&[a, b]);
        assert_eq!(run(&mut checks, (0, 100)), [(b, 0)]);
        time::advance(CHECK_RETRY).await;
        assert_eq!(run(&mut checks, (0, 100)), [(a, 41)]);
    }

    /// One mismatch is looked into at a time, and each peer has its turn.
    #[tokio::test(start_paused = true)]
    async fn mismatches_take_turns() {
        let (a, b) = (test_socket_address(1), test_socket_address(2));
        let mut checks = Checks::default();
        checks.set_peers(&[a, b]);
        let mut looked_into = Vec::new();
        for height in 1..=4 {
            checks.suspect(a, height);
            checks.suspect(b, 50);
            let due = checks.due(None);
            assert_eq!(checks.due(None), [], "one is running");
            checks.finish(due[0], None);
            assert_eq!(checks.due(None), [], "the next one waits a little");
            time::advance(MISMATCH_INTERVAL).await;
            looked_into.extend(due);
        }
        let at = |sender, height| Check::Height {
            height,
            sender,
        };
        assert_eq!(looked_into, [at(a, 1), at(b, 50), at(a, 2), at(b, 50)]);
    }

    #[tokio::test(start_paused = true)]
    async fn old_strikes_do_not_count() {
        let peer = test_socket_address(1);
        let mut strikes = HashMap::new();
        assert!(!strike(&mut strikes, peer));
        assert!(!strike(&mut strikes, peer));
        time::advance(STRIKE_MEMORY).await;
        assert!(!strike(&mut strikes, peer));
        assert!(!strike(&mut strikes, peer));
        assert!(!is_distrusted(&strikes, peer, &HashSet::from([peer])));
        assert!(strike(&mut strikes, peer));
        let other = test_socket_address(2);
        assert!(!is_distrusted(&strikes, peer, &HashSet::from([peer])), "no other peer is left");
        assert!(is_distrusted(&strikes, peer, &HashSet::from([peer, other])));
        assert!(!is_distrusted(&strikes, other, &HashSet::from([peer, other])));
        strike_out(&mut strikes, other);
        assert!(!is_distrusted(&strikes, other, &HashSet::from([peer, other])));
    }
}
