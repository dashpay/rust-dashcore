//! Decides which silent peers a timeout pass kicks, and whether our own link is stalled.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::network::PeerId;

/// How often a timeout pass runs.
pub(super) const TIMEOUT_CHECK: Duration = Duration::from_secs(1);

/// How many request timeouts of our link's downtime a silent peer is held for: the part of
/// its silence in which no peer received anything. With the 10 s base timeout that is 60 s,
/// enough for the 40 s outages seen on testnet.
const LINK_STALL_TIMEOUTS: u32 = 6;

/// What a timeout pass reads of a connected peer.
pub(super) struct Observed {
    pub(super) id: PeerId,
    pub(super) bytes: u64,
    /// Whether part of a message has arrived and the rest has not.
    pub(super) partial: bool,
    /// Replies settled so far. One settled with no new bytes was read earlier and decoded
    /// late, so that wait was the client's.
    pub(super) settled: u64,
    /// When it last sent an answer the ledger waits for, late ones too.
    pub(super) answered: Option<Instant>,
    /// Whether the client itself takes nothing from the connection, so its silence is ours.
    pub(super) blocked: bool,
    /// Whether the ledger still waits for its deadline, so the peer's own silence is not judged.
    pub(super) pending: bool,
    pub(super) in_flight: u64,
    pub(super) timeout: Duration,
}

/// What the passes know of a connected peer.
struct Liveness {
    bytes: u64,
    settled: u64,
    answered: Option<Instant>,
    /// When the peer last sent bytes, had a reply settled, was blocked or was idle.
    owing_since: Instant,
    /// When the silence began of a culprit that was spared, until the peer makes progress. The
    /// ledger moves its requests elsewhere meanwhile, so it can look idle.
    spared_since: Option<Instant>,
    /// Whether the ledger blamed the spared culprit for a request it left unanswered. Only an
    /// answer the ledger waits for is progress then: a peer that sends other bytes, or a reply
    /// the ledger does not track, still ignores the request.
    unanswered: bool,
}

/// What a pass decided.
#[derive(Default)]
pub(super) struct Verdict {
    pub(super) kicked: HashSet<PeerId>,
    /// The kicked peer whose silence no other peer witnessed, if any.
    pub(super) unwitnessed: Option<PeerId>,
    pub(super) spared: usize,
}

/// Decides which peers a timeout pass kicks. A peer silent with work is blamed once our link
/// worked for more than a timeout of its silence, or after more than [`LINK_STALL_TIMEOUTS`]
/// timeouts of downtime. At most one is kicked per timeout.
#[derive(Default)]
pub(super) struct StallJudge {
    liveness: HashMap<PeerId, Liveness>,
    /// The last kick of a silent peer, which paces the next.
    last_kick: Option<Instant>,
    /// Whether our own link may be stalled: the last judgement left a culprit no peer
    /// witnessed, held or waiting to be kicked.
    link_stalled: bool,
    /// When [`Self::observe`] last ran.
    last_tick: Option<Instant>,
    /// How long our link has provably worked: each tick on which some peer's bytes grew adds
    /// the time since the tick before, at most [`TIMEOUT_CHECK`]. A new peer's first counter
    /// is not growth.
    link_up: Duration,
    /// `link_up` at each tick, back to the last tick at or before the oldest silence judged
    /// now or later.
    uptime: VecDeque<(Instant, Duration)>,
}

impl StallJudge {
    pub(super) fn link_stalled(&self) -> bool {
        self.link_stalled
    }

    /// Records the peers' counters. Returns the peers of which a message is still arriving:
    /// small ones arrive whole, so more bytes of an unfinished one are most likely an answer's.
    pub(super) fn observe(&mut self, now: Instant, peers: &[Observed]) -> Vec<PeerId> {
        self.liveness.retain(|id, _| peers.iter().any(|p| p.id == *id));
        let mut any_grew = false;
        let mut receiving = Vec::new();
        for p in peers {
            let entry = self.liveness.entry(p.id).or_insert(Liveness {
                bytes: p.bytes,
                settled: p.settled,
                answered: p.answered,
                owing_since: now,
                spared_since: None,
                unanswered: false,
            });
            let grew = p.bytes > entry.bytes;
            any_grew |= grew;
            if grew && p.partial {
                receiving.push(p.id);
            }
            let tracked = p.answered > entry.answered;
            let answered = p.settled > entry.settled || tracked;
            if tracked || p.blocked || (grew || answered) && !entry.unanswered {
                (entry.spared_since, entry.unanswered) = (None, false);
            }
            if grew || answered || p.blocked {
                entry.owing_since = now;
            } else if p.in_flight == 0 {
                // An idle peer owes no bytes, so its silence before it gets work must not
                // count against its first request.
                entry.owing_since = now;
            }
            (entry.bytes, entry.settled, entry.answered) = (p.bytes, p.settled, p.answered);
        }
        // The cap keeps ticks the pass ran late from counting an outage as uptime.
        if let Some(last) = self.last_tick.filter(|_| any_grew) {
            self.link_up += now.duration_since(last).min(TIMEOUT_CHECK);
        }
        self.last_tick = Some(now);
        self.uptime.push_back((now, self.link_up));
        receiving
    }

    /// How long our link worked since `from`. It overcounts by up to one tick.
    fn uptime_since(&self, from: Instant) -> Duration {
        // The last sample at or before `from`, or the oldest kept if all are later.
        let last = self.uptime.partition_point(|&(at, _)| at <= from).saturating_sub(1);
        let before = self.uptime.get(last).map_or(Duration::ZERO, |&(_, up)| up);
        self.link_up.saturating_sub(before)
    }

    /// Judges the peers last observed. `culprits` maps the peers of stalled requests to when
    /// their silence began.
    pub(super) fn judge(
        &mut self,
        now: Instant,
        peers: &[Observed],
        mut culprits: HashMap<PeerId, Instant>,
    ) -> Verdict {
        self.link_stalled = false;
        let unanswered: HashSet<PeerId> = culprits.keys().copied().collect();
        // Judged on the peer's own counters, not just the ledger: a peer can sit at its cap
        // with no entry there. Pending work with no new bytes and no settled reply for the
        // request timeout means stuck, whatever the ledger thinks.
        for p in peers {
            let Some(liveness) = self.liveness.get(&p.id) else {
                continue;
            };
            let owing = liveness.owing_since;
            let stuck = p.in_flight > 0 && !p.pending && now.duration_since(owing) > p.timeout;
            for since in stuck.then_some(owing).into_iter().chain(liveness.spared_since) {
                let earliest = culprits.entry(p.id).or_insert(since);
                *earliest = (*earliest).min(since);
            }
        }
        // Uptime is kept back to the oldest silence judged now or later: a peer's, a culprit's,
        // or a request's, which the ledger blames from at most two timeouts back.
        let oldest = peers
            .iter()
            .filter_map(|p| now.checked_sub(p.timeout * 2))
            .chain(self.liveness.values().map(|l| l.owing_since))
            .chain(culprits.values().copied())
            .min();
        while self.uptime.get(1).is_some_and(|&(at, _)| oldest.is_none_or(|oldest| at <= oldest)) {
            self.uptime.pop_front();
        }
        if culprits.is_empty() {
            return Verdict::default();
        }

        let mut held = 0;
        let mut silent: Vec<(Instant, &Observed, bool)> = Vec::new();
        for p in peers {
            let Some(&since) = culprits.get(&p.id) else {
                continue;
            };
            // Silence is blamed once our link worked for more than a timeout of it, so the peer
            // had that long to answer, however outages split the uptime.
            let up = self.uptime_since(since);
            let down = now.duration_since(since).saturating_sub(up);
            let witnessed = up > p.timeout;
            if witnessed || down > p.timeout * LINK_STALL_TIMEOUTS {
                silent.push((since, p, witnessed));
            } else {
                held += 1;
            }
        }
        // A silent peer may still be our link failing it, so the one silent the longest
        // goes, and one kick per timeout keeps a stall of our link from taking the whole set
        // at once.
        silent.sort_by_key(|&(since, p, _)| (since, p.id.addr()));
        let due = silent.first().is_some_and(|(_, worst, _)| {
            self.last_kick.is_none_or(|at| now.duration_since(at) > worst.timeout)
        });
        if due {
            self.last_kick = Some(now);
        }
        // The culprits waiting behind kick pacing may be our link's victims too.
        let mut waiting = silent.iter().skip(usize::from(due));
        self.link_stalled = held > 0 || waiting.any(|&(_, _, witnessed)| !witnessed);
        let kick = silent.first().filter(|_| due);
        // A culprit that already left is not spared.
        let mut kicked: HashSet<PeerId> =
            culprits.keys().filter(|id| peers.iter().all(|p| p.id != **id)).copied().collect();
        kicked.extend(kick.map(|(_, p, _)| p.id));
        for (id, since) in culprits.into_iter().filter(|(id, _)| !kicked.contains(id)) {
            if let Some(liveness) = self.liveness.get_mut(&id) {
                liveness.spared_since = Some(since);
                liveness.unanswered |= unanswered.contains(&id);
            }
        }
        Verdict {
            unwitnessed: kick.filter(|(_, _, witnessed)| !witnessed).map(|(_, p, _)| p.id),
            spared: held + silent.len() - usize::from(due),
            kicked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::limits::request_timeout;
    use crate::test_utils::test_socket_address;
    use test_case::test_case;

    /// What a peer of the set does, second by second.
    #[derive(Clone, Copy)]
    enum Role {
        /// Holds a request the ledger tracks and answers others until this second.
        Registered(u64),
        /// Owes bytes the ledger does not track and receives bytes until this second.
        Charged(u64),
        /// Idle, and receives bytes from this second on.
        Delivers(u64),
        /// Connects at this second, idle, and receives nothing.
        Joins(u64),
        /// Owes bytes. Receives until the time in the first field and again from the time
        /// in the second, both in seconds.
        Resumes(u64, u64),
        /// Idle, and receives bytes every this many seconds.
        Whispers(u64),
        /// Holds a request the ledger tracks and receives bytes that answer nothing.
        Chatters,
        /// Holds a request the ledger tracks and answers it only at this second, long after the
        /// ledger gave up on it, then is idle and receives other bytes.
        Late(u64),
        /// Holds a request the ledger tracks and has replies settled that the ledger does not.
        Untracked,
        /// Owes bytes. Repeats being silent for the first field's seconds and receiving for
        /// the second's.
        Flaps(u64, u64),
        /// Owes bytes, and has a reply settled each second until this one with no new bytes.
        Settles(u64),
        /// Owes bytes, and the client takes nothing from it until this second.
        Blocked(u64),
        /// Owes bytes while the ledger still waits for its deadline, until this second.
        Pending(u64),
    }

    impl Role {
        fn receives(self, second: u64) -> bool {
            match self {
                Role::Registered(until) | Role::Charged(until) => second <= until,
                Role::Delivers(from) | Role::Late(from) => second >= from,
                Role::Resumes(until, from) => second <= until || second >= from,
                Role::Whispers(period) => second.is_multiple_of(period),
                Role::Chatters => true,
                Role::Flaps(silent, receiving) => (second - 1) % (silent + receiving) >= silent,
                Role::Joins(_)
                | Role::Settles(_)
                | Role::Untracked
                | Role::Blocked(_)
                | Role::Pending(_) => false,
            }
        }

        /// The last answer before the ledger's deadline, a timeout after it, for a tracked request.
        fn answered(self) -> Option<u64> {
            match self {
                Role::Registered(until) => Some(until),
                Role::Chatters | Role::Untracked | Role::Late(_) => Some(0),
                _ => None,
            }
        }
    }

    /// Peer `n + 1` plays `roles[n]`, judged each second as the timeout monitor does, until
    /// the last second of `link_stalled`. `kicks` lists every kick as the peer, the second
    /// and whether it is banned. `link_stalled` pairs some seconds with whether the judge
    /// then suspects our own link.
    #[test_case(&[Role::Registered(0); 3], &[(1, 61, false), (2, 72, false)], &[(11, true), (41, true), (72, true)]; "every peer silent at once is our link until the bound, then one goes per timeout")]
    #[test_case(&[Role::Registered(1), Role::Registered(2), Role::Registered(3)], &[], &[(25, true)]; "peers going silent a second apart in an outage stay")]
    #[test_case(&[Role::Delivers(0), Role::Registered(0), Role::Delivers(0)], &[(2, 12, true)], &[(12, false)]; "a lone silent request among delivering peers is kicked")]
    #[test_case(&[Role::Registered(0), Role::Delivers(0), Role::Registered(1), Role::Joins(11)], &[(1, 12, true)], &[(12, false)]; "a replacement joining does not unpace the next stall")]
    #[test_case(&[Role::Registered(0), Role::Delivers(0), Role::Registered(0)], &[(1, 12, true), (3, 23, true)], &[(23, false)]; "two stalls beside a delivering peer go a timeout apart")]
    #[test_case(&[Role::Resumes(5, 20), Role::Resumes(5, 20), Role::Charged(5)], &[(3, 30, true)], &[(25, true), (31, false)]; "a peer still silent when the link is back gets a timeout, then is kicked")]
    #[test_case(&[Role::Charged(0), Role::Whispers(3)], &[(1, 33, true)], &[(32, true), (33, false)]; "a lone peer owing bytes beside a pinging idle one is kicked once the pings add up to a timeout")]
    #[test_case(&[Role::Charged(0), Role::Flaps(12, 5)], &[(1, 47, true)], &[(46, true), (47, false)]; "a dead peer beside a flapping link is kicked once its uptime adds up to a timeout")]
    #[test_case(&[Role::Registered(0)], &[(1, 61, false)], &[(41, true), (61, false)]; "a sole silent peer stays through a 40 s outage and is kicked past the bound")]
    #[test_case(&[Role::Registered(0), Role::Registered(0), Role::Joins(12)], &[], &[(13, true)]; "a peer joining during an outage proves nothing")]
    #[test_case(&[Role::Chatters], &[(1, 12, true)], &[(12, false)]; "a sole peer receiving only other bytes is kicked")]
    #[test_case(&[Role::Untracked, Role::Flaps(12, 5)], &[(1, 47, true)], &[(46, true), (47, false)]; "a peer spared in an outage that answers only untracked requests is kicked")]
    #[test_case(&[Role::Late(20)], &[], &[(19, true), (45, false)]; "a peer whose answer an outage held up stays")]
    #[test_case(&[Role::Resumes(0, 55), Role::Charged(0)], &[(2, 65, true)], &[(64, true), (65, false)]; "a peer silent through a 55 s outage gets a timeout after it")]
    #[test_case(&[Role::Registered(0), Role::Registered(0), Role::Registered(0), Role::Charged(20)], &[(1, 12, true), (2, 23, true), (3, 34, true)], &[(34, true)]; "stalls paced past the link's last uptime keep their witness")]
    #[test_case(&[Role::Settles(20), Role::Delivers(0)], &[(1, 31, true)], &[(31, false)]; "a settled reply is progress")]
    #[test_case(&[Role::Blocked(20), Role::Delivers(0)], &[(1, 31, true)], &[(31, false)]; "a wait of ours does not count")]
    #[test_case(&[Role::Pending(20), Role::Delivers(0)], &[(1, 21, true)], &[(21, false)]; "a peer is not stuck before the deadline of the ledger")]
    fn the_stall_judge_kicks_one_peer_per_shared_stall(
        roles: &[Role],
        kicks: &[(u8, u64, bool)],
        link_stalled: &[(u64, bool)],
    ) {
        let id = |n: u8| PeerId::for_test(test_socket_address(n), 0);
        let timeout = request_timeout(0);
        let peer = |n: u8, role: Role| Observed {
            id: id(n),
            bytes: 0,
            partial: false,
            settled: 0,
            answered: None,
            blocked: false,
            pending: false,
            in_flight: (!matches!(role, Role::Delivers(_) | Role::Joins(_) | Role::Whispers(_)))
                .into(),
            timeout,
        };
        let playing = |n: u8| roles[usize::from(n) - 1];
        let all = 1..=roles.len() as u8;
        let mut peers: Vec<_> = (all.clone())
            .filter(|n| !matches!(playing(*n), Role::Joins(_)))
            .map(|n| (n, peer(n, playing(n))))
            .collect();
        let start = Instant::now();
        let at = |second: u64| start + TIMEOUT_CHECK * second as u32;
        let mut judge = StallJudge::default();
        let (mut kicked_at, mut stalled_at) = (Vec::new(), Vec::new());

        for second in 1..=link_stalled.last().map_or(0, |&(second, _)| second) {
            let joining = |n: &u8| matches!(playing(*n), Role::Joins(at) if at == second);
            peers.extend(all.clone().filter(joining).map(|n| (n, peer(n, playing(n)))));
            for (n, p) in &mut peers {
                let role = playing(*n);
                p.bytes += 100 * u64::from(role.receives(second));
                p.settled += u64::from(match role {
                    Role::Settles(until) => second <= until,
                    Role::Untracked => true,
                    _ => false,
                });
                if matches!(role, Role::Late(from) if second == from) {
                    (p.answered, p.in_flight) = (Some(at(second)), 0);
                }
                p.blocked = matches!(role, Role::Blocked(until) if second <= until);
                p.pending = matches!(role, Role::Pending(until) if second <= until);
            }
            let culprits = peers.iter().filter_map(|(n, p)| {
                let last = playing(*n).answered()?;
                let expires = last + timeout.as_secs() + 1;
                (second == expires).then(|| (p.id, at(last)))
            });
            let culprits = culprits.collect();
            let observed: Vec<_> = peers
                .iter()
                .map(|(_, p)| Observed {
                    ..*p
                })
                .collect();
            judge.observe(at(second), &observed);
            let verdict = judge.judge(at(second), &observed, culprits);
            for (n, p) in &peers {
                if verdict.kicked.contains(&p.id) {
                    kicked_at.push((*n, second, verdict.unwitnessed != Some(p.id)));
                }
            }
            if link_stalled.iter().any(|&(at, _)| at == second) {
                stalled_at.push((second, judge.link_stalled()));
            }
            peers.retain(|(_, p)| !verdict.kicked.contains(&p.id));
        }

        assert_eq!(kicked_at, kicks);
        assert_eq!(stalled_at, link_stalled);
    }
}
