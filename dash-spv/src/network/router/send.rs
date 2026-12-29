//! The router's outbound path (PLAN-r3 §2.5.3, §2.5.4): each request the ledger routes or hedges
//! is charged as the peer receives it, attached, admitted by its connection's gate, then pushed
//! by `send_if_live`, or withdrawn. Every external push goes through the same gate.
//!
//! Lock order: the connection's gate, then the ledger lock, then dash-p2p's peer `send` and
//! `transport` mutexes, which are leaves: `push` takes nothing else under them (O5, O6 r9-1,
//! O7 r10-1). The connection table's lock is never taken under a gate or the ledger lock and
//! never takes a gate: `outs` copies the table and drops its lock first, and `deliver` takes it,
//! then the ledger lock.

use std::cell::Cell;
use std::sync::Arc;

use dash_p2p::{CommandString, NetCore, OutMsg, PeerHandle, ServiceFlags};
use dashcore::consensus::serialize;
use dashcore::network::message::{NetworkMessage, RawNetworkMessage};
use parking_lot::{Mutex, MutexGuard};

use super::Shared;
use crate::network::costs::{as_sent, Ledger as CostLedger};
use crate::network::ledger::{AttemptId, RoutePeer};
use crate::network::limits::request_timeout;
use crate::network::PeerId;

/// The largest payload an external push may carry.
pub(super) const MAX_OUT_MSG: usize = 1 << 20;

thread_local! {
    /// How many ledger calls that may run router code under the ledger lock this thread is in.
    static UNDER_LEDGER: Cell<u32> = const { Cell::new(0) };
}

/// Runs `f`, a ledger call that may run router code under the ledger lock, with this thread
/// marked so `Out::gate` asserts no gate is taken there (C11). The mark clears on unwind too.
pub(super) fn under_ledger<T>(f: impl FnOnce() -> T) -> T {
    struct Mark;
    impl Drop for Mark {
        fn drop(&mut self) {
            UNDER_LEDGER.set(UNDER_LEDGER.get() - 1);
        }
    }
    UNDER_LEDGER.set(UNDER_LEDGER.get() + 1);
    let _mark = Mark;
    f()
}

/// A connection's gate: its check and its push are one step, so at most one external push
/// crosses `fPauseSend` (PLAN-r3 §2.5.4).
#[derive(Default)]
pub(super) struct SendGate(Mutex<()>);

/// An admitted connection the outbound path may push to.
#[derive(Clone)]
pub(super) struct Out {
    pub(super) peer: PeerHandle,
    pub(super) id: PeerId,
    pub(super) book: Arc<CostLedger>,
    gate: Arc<SendGate>,
    pub(super) lag_ms: u32,
    cap: u64,
    serving: u64,
    served: u64,
}

/// The cap and serving rate the flow controller last set (D8). A connection marked
/// for disconnect is blocked, so the ledger reserves nothing on it under its lock, even for a
/// pass whose table predates the mark (Opus r1 m-1).
impl RoutePeer for Out {
    fn id(&self) -> PeerId {
        self.id
    }
    fn blocked(&self) -> bool {
        self.peer.disconnect_requested()
    }
    fn in_flight_bytes(&self) -> u64 {
        self.book.in_flight_bytes()
    }
    fn cap(&self) -> u64 {
        self.cap
    }
    fn serving_rate(&self) -> u64 {
        self.serving
    }
    fn served(&self) -> u64 {
        self.served
    }
}

impl Out {
    /// Whether it takes a push now: not closing and under `fPauseSend`.
    fn open(&self) -> bool {
        !self.peer.disconnect_requested() && !self.peer.pause_send()
    }

    /// Whether it serves compressed headers, so a `getheaders` goes as `getheaders2`.
    fn headers2(&self) -> bool {
        self.peer.version_services().get() & ServiceFlags::NODE_HEADERS_COMPRESSED.get() != 0
    }

    /// Takes the gate, never under the ledger lock (C11).
    pub(super) fn gate(&self) -> MutexGuard<'_, ()> {
        debug_assert!(UNDER_LEDGER.get() == 0, "a send gate taken under the ledger lock");
        self.gate.0.lock()
    }
}

/// `msg`'s payload as dash-p2p pushes it: dashcore's encoding without the 24-byte header (D12).
fn encode(msg: &NetworkMessage) -> OutMsg {
    let raw = serialize(&RawNetworkMessage {
        magic: 0,
        payload: msg.clone(),
    });
    OutMsg::new(CommandString::from_static(msg.cmd()), raw[24..].to_vec())
}

impl Shared {
    /// Pushes an untracked message to `out` through its gate, charging the replies it awaits.
    pub(super) fn push(&self, core: &NetCore, out: &Out, msg: &NetworkMessage) -> bool {
        let msg = as_sent(msg, out.headers2());
        let encoded = encode(&msg);
        let _gate = out.gate();
        if encoded.payload.len() > MAX_OUT_MSG || !out.open() {
            return false;
        }
        #[cfg(test)]
        self.hooks.send.after_check.run();
        out.book.charge_untracked(&msg);
        core.push(&out.peer, encoded);
        true
    }

    /// The admitted connections that `finalize` is not closing.
    pub(super) fn outs(&self, core: &NetCore) -> Vec<Out> {
        let peers = core.peers();
        let conns = self.conns.lock();
        let live = peers.iter().filter_map(|peer| {
            let conn = conns.get(&peer.id()).filter(|c| !c.closing && c.admitted.is_some())?;
            Some(Out {
                peer: peer.clone(),
                id: conn.id,
                book: conn.book.clone(),
                gate: conn.gate.clone(),
                lag_ms: conn.lag_ms,
                cap: conn.cap,
                serving: conn.serving,
                served: conn.served,
            })
        });
        live.collect()
    }

    /// One route pass, as the legacy `route_ledger` runs it: ends the pins whose connection
    /// left (D24), releases the charges resolved without a reply, then sends each route and
    /// hedge in this step, so every reservation is attached or withdrawn here (O13), then
    /// releases again before the keyless queue. Room freed after the routes were chosen wakes
    /// the drain while work is left.
    pub(super) fn route(&self, core: &NetCore) {
        let live = self.outs(core);
        under_ledger(|| self.ledger.end_pins_off(|pin| live.iter().any(|out| out.id == pin)));
        self.release(&live);
        let outs: Vec<_> = live.iter().filter(|out| out.open()).cloned().collect();
        let (ledger, costs) = (&self.ledger, &self.costs);
        let sends = under_ledger(|| {
            let mut sends = ledger.route(&outs, costs);
            sends.extend(ledger.hedge(&outs, costs));
            sends
        });
        for (conn, attempt, msg) in sends {
            let out = outs.iter().find(|out| out.id == conn);
            debug_assert!(out.is_some(), "the ledger routed to a connection outside the pass");
            match out {
                Some(out) => self.reserved(core, out, attempt, &msg),
                None => ledger.unreserve(attempt),
            }
        }
        let freed = self.release(&live);
        self.keyless(core, &outs);
        if freed && !(ledger.is_empty() && self.keyless.lock().0.is_empty()) {
            self.wake.notify_waiters();
        }
    }

    /// Releases the charges the ledger resolved without a reply. Returns whether one was on a
    /// connection that takes a push, which then has new room.
    fn release(&self, live: &[Out]) -> bool {
        let mut freed = false;
        for (owner, charge) in self.ledger.take_released() {
            if let Some(out) = live.iter().find(|out| out.id == owner) {
                out.book.release_ids(&[charge]);
                freed |= out.open();
            }
        }
        freed
    }

    /// Charges a reserved send as `out` receives it and attaches the records, then pushes it
    /// under the ledger lock if its slot is still unresolved, or withdraws it if `out` no longer
    /// takes a push.
    fn reserved(&self, core: &NetCore, out: &Out, attempt: AttemptId, msg: &NetworkMessage) {
        let headers2 = out.headers2();
        let charges = out.book.charge_tracked(&as_sent(msg, headers2));
        #[cfg(test)]
        self.hooks.send.after_charge.run();
        let Some(reserved) = self.ledger.attach(attempt, out.id, charges) else {
            return;
        };
        #[cfg(test)]
        self.hooks.send.after_attach.run();
        let gate = out.gate();
        if !out.open() {
            drop(gate);
            return reserved.unreserve();
        }
        under_ledger(|| {
            reserved.send_if_live(request_timeout(out.lag_ms), |_, msg| {
                core.push(&out.peer, encode(&as_sent(msg, headers2)));
            })
        });
        drop(gate);
        #[cfg(test)]
        self.hooks.send.after_send.run();
    }

    /// Sends the queued untracked messages in order, each through the gate of the open
    /// connection with the least in flight. A refused one goes back to the front, for the next
    /// open connection, as the legacy `route_keyless` does after a failed write.
    fn keyless(&self, core: &NetCore, outs: &[Out]) {
        let open = || outs.iter().filter(|o| o.open() && o.in_flight_bytes() < o.cap());
        while let Some(out) = open().min_by_key(|out| out.in_flight_bytes()) {
            let Some(queued) = self.keyless.lock().0.pop_front() else {
                break;
            };
            if !self.push(core, out, &queued.0) {
                self.keyless.lock().0.push_front(queued);
                if out.open() {
                    break;
                }
            }
        }
    }
}
