//! The peer supervisor (SB16 S6d, C6): legacy's bad-lag rule, last resort, probed peers and
//! underserving swap (manager.rs `Supervisor`). Its closes leave no back-off entry (R-f, R-h),
//! but it settles an owed one's (m-1).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use dash_p2p::{NetCore, Why};

use super::Shared;
use crate::network::limiter::SLOW_RATE_FRACTION;
use crate::network::limits::{
    BAD_LAG_FLOOR_MS, BAD_LAG_MULTIPLIER, CONNECT_DEADLINE, MAX_PROBED, SWAP_BACK_AFTER,
    SWAP_COOLDOWN,
};

/// A connection's rank for its round's last resort, the least bad first: lag, read, deadline.
type Rank = (u32, i64, Option<Instant>);

/// A fill round's state, kept while it dials, has owed entries or any connection of it is open.
#[derive(Clone, Default)]
pub(super) struct Round {
    /// Its dials have not all settled.
    pub(super) dialling: bool,
    /// It kept a connection judged good: legacy's `accepted`, or a swap.
    pub(super) accepted: bool,
    /// Its timed-out connections closed undecided, by rank and address (m-1),
    /// with none for one exempt from back-off or kicked with a stored, unjudged pong (BL-1195).
    pub(super) owed: Vec<(Rank, Option<SocketAddr>)>,
}

#[derive(Default)]
pub(super) struct Supervisor {
    /// First-pong lags by round and read, each lower than every one before it: the bad-lag line.
    pub(super) bests: Vec<((u64, i64), u32)>,
    /// The connection a fill round may swap out for an admission past `max_peers`.
    pub(super) swap: Option<dash_p2p::PeerId>,
    /// A swap's slow connection and its admitted replacement, until the replacement is judged.
    pub(super) pending: Option<(dash_p2p::PeerId, dash_p2p::PeerId)>,
    pub(super) woken: bool,
    /// The connections the judge took at their first pong or deadline: a pong after is dropped.
    pub(super) judged: HashSet<dash_p2p::PeerId>,
    /// The fill rounds run, which name each connection's round.
    pub(super) round: u64,
    pub(super) rounds: HashMap<u64, Round>,
    pub(super) last_swap: Option<Instant>,
    /// When each address was swapped out, for [`SWAP_BACK_AFTER`].
    pub(super) swapped_out: HashMap<SocketAddr, Instant>,
    /// Addresses closed for bad lag, by their lowest lag, `u32::MAX` for none, as legacy's.
    pub(super) probed: HashMap<SocketAddr, u32>,
}

impl Supervisor {
    /// The lag from which a connection is bad, by the pongs read up to `read`, or all of them.
    fn bad_lag(&self, read: Option<(u64, i64)>) -> u32 {
        let bests = self.bests.iter().filter(|b| read.is_none_or(|read| b.0 <= read));
        let best = bests.map(|b| b.1).min().unwrap_or(u32::MAX);
        best.saturating_mul(BAD_LAG_MULTIPLIER).max(BAD_LAG_FLOOR_MS)
    }

    /// The probed addresses, the lowest lag first, and how many of them are backups, below the
    /// bad-lag line. The rest were turned away.
    pub(super) fn probed(&self) -> (Vec<SocketAddr>, usize) {
        let mut probed: Vec<_> = self.probed.iter().map(|(addr, lag)| (*lag, *addr)).collect();
        probed.sort_unstable();
        let backups = probed.partition_point(|(lag, _)| *lag < self.bad_lag(None));
        (probed.into_iter().map(|(_, addr)| addr).collect(), backups)
    }

    /// The addresses swapped out in the last [`SWAP_BACK_AFTER`].
    pub(super) fn swapped_out(&mut self, now: Instant) -> HashSet<SocketAddr> {
        self.swapped_out.retain(|_, at| now.saturating_duration_since(*at) < SWAP_BACK_AFTER);
        self.swapped_out.keys().copied().collect()
    }

    /// Unjudged, or judged and waiting on its round.
    fn undecided(&self, id: &dash_p2p::PeerId, c: &super::Conn) -> bool {
        c.judge_at.is_some() && (c.ping_ms.is_none() || self.judged.contains(id))
    }
}

impl Shared {
    /// Judges each admitted connection and reserve at its first pong, or as unmeasured once its
    /// deadline passed with none, by legacy's handshake-ping rule (D11, Q4): unmeasured, or at
    /// least [`BAD_LAG_MULTIPLIER`] times the best and [`BAD_LAG_FLOOR_MS`], is bad. A bad one, by
    /// round, worst first, of equal lags the latest, is closed and probed if its round kept one,
    /// or one of it or an earlier round is decided; it waits while one of them is undecided or
    /// its round dials, and is else the last resort, unless an owed one outranks it.
    /// Each is rated against the best of the pongs of earlier rounds, and of its own round read
    /// up to it, judged by then; one judged good that a later-judged one puts over is judged again.
    /// Good reserves go last, by first read, then earliest deadline (moved by read-blocks); each
    /// waits while an admitted one of its round is undecided, then joins a short set, swaps, or is
    /// closed full and probed.
    /// A swap's replacement judged good closes the slow connection if it is still admitted and
    /// not read-blocked, or is closed itself if that one started blocking or our link is
    /// stalled, as legacy's; the swap then stays wanted.
    /// A first pong read after a read-block is never bad nor the best, nor swaps over the line.
    /// One read-blocked at its deadline is not timed out until its reader is free.
    pub(super) fn judge(&self, core: &NetCore) {
        let (now, peers) = (core.clock().steady(), core.peers());
        let mut open: HashSet<_> =
            peers.iter().filter(|p| !p.disconnect_requested()).map(|p| p.id()).collect();
        let mut conns = self.conns.lock();
        let mut due: Vec<_> = (conns.iter_mut().filter(|(id, c)| !c.closing && open.contains(id)))
            .filter_map(|(id, c)| {
                let late = |at: &Instant| now >= *at && !self.ledger.is_blocked(c.id);
                let at = c.judge_at.filter(|at| c.ping_ms.is_some() || late(at))?;
                c.judge_at = None;
                let spared = c.ping_blocked && c.ping_ms.is_some();
                let key = (c.round, c.pong_us);
                Some((*id, c.id.addr(), spared, (key, at), c.ping_ms.unwrap_or(u32::MAX)))
            })
            .collect();
        let mut sup = self.supervisor.lock();
        sup.judged.retain(|id| conns.contains_key(id));
        sup.judged.extend(due.iter().map(|d| d.0));
        sup.rounds.retain(|r, s| {
            !s.owed.is_empty() || s.dialling || conns.values().any(|c| c.round == *r)
        });
        let best = |s: &Supervisor, read| s.bests.iter().filter(|b| b.0 <= read).map(|b| b.1).min();
        let over = |s: &Supervisor, read, lag| lag >= s.bad_lag(Some(read));
        let decided = |(id, c): &(_, &super::Conn)| {
            c.judge_at.is_none()
                && c.admitted.is_some()
                && !c.closing
                && !c.ping_blocked
                && open.contains(*id)
                && !due.iter().any(|d| d.0 == **id)
        };
        let rerated: Vec<_> = (conns.iter().filter(decided))
            .filter_map(|(id, c)| {
                Some((*id, c.id.addr(), false, ((c.round, c.pong_us), now), c.ping_ms?))
            })
            .filter(|&(.., (read, _), lag)| !over(&sup, read, lag))
            .collect();
        for &(.., spared, (read, _), lag) in &due {
            if !spared && best(&sup, read).is_none_or(|best| best > lag) {
                sup.bests.retain(|&(at, ms)| at < read || ms < lag);
                sup.bests.push((read, lag));
            }
        }
        due.extend(rerated.into_iter().filter(|&(.., (read, _), lag)| over(&sup, read, lag)));
        due.sort_by_key(|&(i, .., r, l)| (r.0 .0, Reverse((l, r, conns[&i].reserve.is_some()))));
        let mut due: Vec<_> = (due.into_iter())
            .map(|(id, addr, spared, (read, at), lag)| {
                (id, addr, spared, over(&sup, read, lag), lag, at)
            })
            .collect();
        let good = |d: &(_, _, _, bool, _, _)| !d.3 && conns[&d.0].reserve.is_some();
        due.sort_by_key(|d| good(d).then(|| (conns[&d.0].pong_us, d.5)));
        sup.pending.take_if(|(_, new)| !open.contains(new));
        let stalled = self.link_looks_stalled();
        for (id, addr, spared, over, lag, at) in due {
            let (round, reserve) = (conns[&id].round, conns[&id].reserve.is_some());
            let other = |(o, c): (&dash_p2p::PeerId, &super::Conn)| {
                *o != id
                    && (c.admitted.is_some() || c.reserve.is_some())
                    && !c.closing
                    && c.round <= round
                    && open.contains(o)
            };
            let others: Vec<_> = conns.iter().filter(|o| other(*o)).map(|o| o.1.judge_at).collect();
            let state = sup.rounds.get(&round).cloned().unwrap_or_default();
            let named = sup.swap.is_some() || sup.pending.is_some_and(|(_, new)| new == id);
            if stalled && named && (!over || lag == u32::MAX) {
                self.swap_wanted.store(true, Ordering::Relaxed);
            }
            let bad = !spared && over && (others.contains(&None) || state.accepted);
            if !spared && over && !bad && (state.dialling || !others.is_empty()) {
                conns.entry(id).and_modify(|c| c.judge_at = Some(at));
                continue;
            }
            let set = |(o, c): (&dash_p2p::PeerId, &super::Conn)| {
                c.admitted.is_some() && !c.closing && open.contains(o)
            };
            let live = |slow: &_| conns.get_key_value(slow).filter(|o| set(*o)).map(|o| o.1.id);
            let free = |c| !stalled && !self.ledger.is_blocked(c);
            let (mut refused, mut swap) = (false, None);
            if let Some((slow, _)) = sup.pending.take_if(|(_, new)| *new == id).filter(|_| !bad) {
                match live(&slow) {
                    Some(c) if !over && free(c) => swap = Some(slow),
                    Some(_) => refused = true,
                    None => {}
                }
            }
            if reserve && !bad {
                if !over
                    && conns.iter().any(|o| set(o) && o.1.round == round && o.1.judge_at.is_some())
                {
                    conns.entry(id).and_modify(|c| c.judge_at = Some(at));
                    continue;
                }
                let short = conns.iter().filter(|o| set(*o)).count() < self.max_peers;
                swap = sup.swap.filter(|slow| !short && !over && live(slow).is_some_and(free));
                refused = !short && swap.is_none();
            }
            let state = sup.rounds.entry(round).or_default();
            state.accepted |= !over && !refused;
            state.owed.retain(|_| !state.accepted);
            let rank = (lag, conns[&id].pong_us, Some(at));
            let bad = bad || over && !spared && !refused && self.settle(state, Some(rank), now);
            if reserve && !bad && !refused {
                let c = conns.get_mut(&id).expect("a due connection");
                (c.admitted, c.answered) = (c.reserve.take(), false);
                self.send(super::NetworkEvent::PeerConnected(addr));
                self.updated(&conns);
            }
            if let Some(slow) = swap {
                open.remove(&slow);
                sup.swapped_out.insert(conns[&slow].id.addr(), now);
                (sup.last_swap, sup.swap) = (Some(now), None);
                core.disconnect(slow, Why::Processor("swapped out"));
            }
            if !bad && !refused || !open.remove(&id) {
                continue;
            }
            let why = if bad {
                "bad lag"
            } else if reserve {
                "full"
            } else {
                "swap refused"
            };
            tracing::info!(target: "dash_spv::network", "{addr}: lag {lag} ms, closed: {why}");
            core.disconnect(id, Why::Processor(why));
            let best = sup.probed.entry(addr).or_insert(lag);
            *best = (*best).min(lag);
            if sup.probed.len() > MAX_PROBED {
                let worst = sup.probed.iter().max_by_key(|(_, lag)| **lag).map(|(addr, _)| *addr);
                worst.map(|addr| sup.probed.remove(&addr));
            }
        }
        let mut rounds: Vec<_> = sup.rounds.keys().copied().collect();
        rounds.sort_unstable();
        let mut set = false;
        for s in rounds {
            let live =
                conns.iter().filter(|(id, c)| c.round <= s && !c.closing && open.contains(*id));
            let undecided = live.clone().any(|(id, c)| c.round == s && sup.undecided(id, c));
            set |= live.filter(|(_, c)| c.admitted.is_some()).count() > 0;
            let round = sup.rounds.get_mut(&s).expect("a listed round");
            if !round.dialling && !undecided && !round.owed.is_empty() {
                set |= !set && self.settle(round, None, now);
                round.owed.clear();
            }
        }
        let new = sup.pending.map(|p| p.1);
        let waits = conns.iter().any(|(id, c)| {
            (c.judge_at.is_some() || new == Some(*id)) && now < c.opened + CONNECT_DEADLINE
                || !open.contains(id)
        });
        (!waits && std::mem::take(&mut sup.woken)).then(|| self.lost.notify_one());
    }

    /// Settles a decided round's owed connections against its last resort ranked `rank`, if
    /// any: the best that outranks it takes the kick back-off, and whether one did is returned.
    fn settle(&self, round: &mut Round, rank: Option<Rank>, now: Instant) -> bool {
        let best = std::mem::take(&mut round.owed).into_iter().min();
        best.filter(|o| rank.is_none_or(|rank| o.0 < rank))
            .inspect(|o| o.1.iter().for_each(|at| self.back_off(*at, now)))
            .is_some()
    }

    /// The timer's rule for a request-timeout culprit, legacy's round decision (m-1): whether it
    /// is kicked. An undecided one is closed with no back-off if its round kept one or the set
    /// has another open or kicked by this pass, or, owed, while its round dials or has another
    /// undecided; else, its round's last resort, it is kicked unless an owed one outranks it.
    /// An exempt one is owed with no address, as is one kicked with a stored, unjudged pong, so
    /// each still ranks in its round (BL-1195).
    pub(super) fn kicks(
        &self,
        out: &super::send::Out,
        outs: &[super::send::Out],
        kicked: &HashSet<dash_p2p::PeerId>,
        now: Instant,
    ) -> bool {
        let (conns, mut sup) = (self.conns.lock(), self.supervisor.lock());
        let Some(x) = conns.get(&out.peer.id()) else {
            return true;
        };
        let lag = x.ping_ms.map_or(u32::MAX, |ms| ms * u32::from(!x.ping_blocked));
        let rank = (lag, x.pong_us, x.judge_at);
        if !sup.undecided(&out.peer.id(), x) {
            sup.rounds.entry(x.round).or_default().owed.extend(x.judge_at.map(|_| (rank, None)));
            return true;
        }
        let (mut set, mut mates) = (false, false);
        for (o, c) in outs.iter().filter_map(|o| Some((o, conns.get(&o.peer.id())?))) {
            let (open, undecided) = (!o.peer.disconnect_requested(), c.judge_at.is_some());
            let open = o.id != out.id && (open || kicked.contains(&o.peer.id()));
            set |= open && (c.round < x.round || c.round == x.round && !undecided);
            mates |= open && c.round == x.round && undecided && !o.peer.disconnect_requested();
        }
        mates |= (conns.values())
            .any(|c| c.reserve.is_some() && c.round == x.round && c.judge_at.is_some());
        let round = sup.rounds.entry(x.round).or_default();
        let stash = round.accepted || set;
        let wait = !stash && (round.dialling || mates);
        let at = (!super::exempt(&out.peer)).then_some(out.id.addr());
        round.owed.extend(wait.then_some((rank, at)));
        !stash && !wait && !self.settle(round, Some(rank), now)
    }

    /// Legacy's `underserving_peer`: the admitted connection serving below
    /// [`SLOW_RATE_FRACTION`] of the best rate, among two or more measured. A read-blocked one
    /// is neither ranked nor named, however long it waits (D10).
    pub(super) fn underserving(&self) -> Option<dash_p2p::PeerId> {
        let conns = self.conns.lock();
        let measured: Vec<_> = (conns.iter())
            .filter(|(_, c)| c.admitted.is_some() && !c.closing && c.serving > 0)
            .filter(|(_, c)| !self.ledger.is_blocked(c.id))
            .map(|(id, c)| (*id, c.serving))
            .collect();
        let best = measured.iter().map(|(_, rate)| *rate).max()?;
        let (id, worst) = measured.iter().copied().min_by_key(|(_, rate)| *rate)?;
        (measured.len() > 1 && (worst as f64) < best as f64 * SLOW_RATE_FRACTION).then_some(id)
    }

    /// An underserving connection a full set may swap out, once [`SWAP_COOLDOWN`] passed since
    /// the last swap and while our link is not stalled, as legacy's `repair_round`. Until then a
    /// wanted swap stays wanted, so the dial task looks again.
    pub(super) fn swap_due(&self, now: Instant) -> Option<dash_p2p::PeerId> {
        let slow = self.underserving();
        let cooled = self.supervisor.lock().last_swap.is_none_or(|at| now >= at + SWAP_COOLDOWN);
        if !cooled || self.link_looks_stalled() {
            return None;
        }
        self.swap_wanted.store(false, Ordering::Relaxed);
        slow
    }

    /// Whether legacy's round has not ended (BL-1195): a connection, reserve or pending swap's
    /// replacement is undecided within [`CONNECT_DEADLINE`] of its start, or one is closed and not
    /// yet finalized. A fill then is a wake `judge` delivers once none is, as legacy keeps one.
    pub(super) fn deciding(&self, core: &NetCore) -> bool {
        let open: HashSet<_> =
            core.peers().iter().filter(|p| !p.disconnect_requested()).map(|p| p.id()).collect();
        let (now, conns, mut sup) =
            (core.clock().steady(), self.conns.lock(), self.supervisor.lock());
        let new = sup.pending.map(|p| p.1);
        let undecided = conns.iter().any(|(id, c)| {
            (c.judge_at.is_some() || new == Some(*id)) && now < c.opened + CONNECT_DEADLINE
                || !open.contains(id)
        });
        sup.woken |= undecided;
        undecided
    }
}
