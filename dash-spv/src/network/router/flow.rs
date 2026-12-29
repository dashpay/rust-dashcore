//! The flow controller (SB16 S6d, D8, D9): legacy's limiters over the router's connections, one
//! pass each [`FLOW_TICK`], as legacy's flow task (manager.rs `spawn_flow_controller`). Its caps
//! bound only our own requests: it never closes, kicks or reports a peer (R-i).

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use dash_p2p::NetCore;

use super::Shared;
use crate::network::limiter::{link_silent, PeerFlow, FLOW_TICK};

/// Each connection's limiter, with what it had received and how often the drain had read-blocked
/// it at the last pass.
#[derive(Default)]
pub(super) struct Flow {
    /// When the last pass ran.
    at: Option<Instant>,
    pub(super) peers: HashMap<dash_p2p::PeerId, Peer>,
    /// The connection last named underserving.
    slow: Option<dash_p2p::PeerId>,
}

pub(super) struct Peer {
    pub(super) flow: PeerFlow,
    received: u64,
    blocks: u64,
    /// Whether it was read-blocked at the last pass.
    paused: bool,
}

/// The session's flow task, which also judges lags for the supervisor.
pub(super) async fn run(core: Arc<NetCore>, shared: Arc<Shared>) {
    let mut ticker = tokio::time::interval(FLOW_TICK);
    loop {
        ticker.tick().await;
        let mut flow = shared.flow.lock();
        flow.pass(&core, &shared);
        shared.judge(&core);
    }
}

/// Whether a pass now moves a pong deadline: blocked now, since the last pass or at it (DEC-2861).
pub(super) fn moves(peer: Option<&Peer>, blocks: u64, blocked: bool) -> bool {
    blocked || peer.is_some_and(|p| p.paused) || blocks != peer.map_or(0, |p| p.blocks)
}

impl Flow {
    /// Sizes each admitted connection's cap and serving rate, as a legacy tick. A connection
    /// read-blocked now, or blocked by the drain since the last pass, is
    /// blocked for the tick, so a park between passes takes no serving sample either (D9).
    /// A connection newly named underserving wakes the dial task, as legacy's (C6). While our
    /// own link looks stalled the caps stay and none is named. One
    /// read-blocked at any time since the last pass has its pong deadline moved by that span,
    /// so time its reader could not read is not time it took to answer (DEC-2276 (1)).
    pub(super) fn pass(&mut self, core: &NetCore, shared: &Shared) {
        let now = core.clock().steady();
        let span = self.span(now);
        self.at = Some(now);
        for c in shared.conns.lock().values_mut().filter(|c| c.reserve.is_some()) {
            let blocked = shared.ledger.is_blocked(c.id);
            if moves(None, std::mem::replace(&mut c.blocks, blocked.into()), blocked) {
                c.judge_at = c.judge_at.map(|at| at + span);
            }
        }
        let outs = shared.outs(core);
        self.peers.retain(|id, _| outs.iter().any(|out| out.peer.id() == *id));
        if outs.is_empty() {
            return;
        }
        let blocked: Vec<_> = outs.iter().map(|out| shared.ledger.is_blocked(out.id)).collect();
        let blocks: Vec<_> = {
            let conns = shared.conns.lock();
            outs.iter().map(|out| conns.get(&out.peer.id()).map_or(0, |c| c.blocks)).collect()
        };
        let in_flight: Vec<_> = outs.iter().map(|out| out.book.in_flight_bytes()).collect();
        let received: Vec<_> = outs.iter().map(|out| out.peer.recv_bytes()).collect();
        let silent = link_silent(outs.iter().enumerate().map(|(n, out)| {
            let last = self.peers.get(&out.peer.id()).map_or(received[n], |peer| peer.received);
            (received[n].saturating_sub(last), in_flight[n])
        }));
        shared.link_silent.store(silent, Ordering::Relaxed);
        let stalled = shared.link_looks_stalled();
        let mut sized = Vec::with_capacity(outs.len());
        for (n, out) in outs.iter().enumerate() {
            let received = received[n];
            let peer = self.peers.entry(out.peer.id()).or_insert_with(|| Peer {
                flow: PeerFlow::new(received),
                received,
                blocks: 0,
                paused: false,
            });
            peer.received = received;
            let paused = moves(Some(peer), blocks[n], blocked[n]);
            let waited = std::mem::replace(&mut peer.blocks, blocks[n]) != blocks[n];
            let cap = peer.flow.tick(received, in_flight[n], stalled, blocked[n] || waited);
            peer.paused = blocked[n];
            let rates = (peer.flow.serving_rate(), peer.flow.limiter.served as u64);
            sized.push((out.peer.id(), cap, rates, paused));
        }
        let mut conns = shared.conns.lock();
        for (id, cap, rates, paused) in sized {
            if let Some(conn) = conns.get_mut(&id) {
                (conn.cap, (conn.serving, conn.served)) = (cap, rates);
                if paused {
                    conn.judge_at = conn.judge_at.map(|at| at + span);
                    conn.ping_blocked |= conn.ping_ms.is_none();
                }
            }
        }
        drop(conns);
        if stalled {
            return;
        }
        let slow = shared.underserving();
        if std::mem::replace(&mut self.slow, slow) != slow && slow.is_some() {
            shared.swap_wanted.store(true, Ordering::Relaxed);
            shared.lost.notify_one();
        }
    }

    /// The span a pass at `now` moves a deadline by: the time since the last pass, or a tick.
    pub(super) fn span(&self, now: Instant) -> std::time::Duration {
        self.at.map_or(FLOW_TICK, |at| now.saturating_duration_since(at))
    }
}
