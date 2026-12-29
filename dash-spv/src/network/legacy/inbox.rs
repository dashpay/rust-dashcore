//! One bounded receive queue per connection between its reader and the pump.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::network::ledger::RequestLedger;
use crate::network::legacy::peer::PeerEvent;
use crate::network::limits::LOCAL_QUEUE_LEN;
use crate::network::{InboundMessage, PeerId};

/// A connection's reader stops reading while its queued messages exceed this many wire bytes,
/// so a queue holds at most this plus one message.
// Core: net.cpp CNode::MarkReceivedMsgsForProcessing, fPauseRecv
pub const RECV_FLOOD_SIZE: u64 = 1024 * 1024;

#[derive(Default)]
struct Queue {
    events: VecDeque<(PeerEvent, u64)>,
    bytes: u64,
    space: Arc<Notify>,
    /// Its reader waits for space.
    waiting: bool,
    /// Its reader waited since the liveness monitor last looked.
    waited: bool,
    /// How many times its reader started or stopped waiting. Only grows.
    waits: u64,
    /// The hub parked its last message: nothing more is taken until it resumes.
    parked: bool,
}

impl Queue {
    /// Whether its connection's `Disconnected` is queued.
    fn closing(&self) -> bool {
        matches!(self.events.back(), Some((PeerEvent::Disconnected(_), _)))
    }
}

#[derive(Default)]
struct Queues {
    queues: HashMap<PeerId, Queue>,
    /// The non-empty queues, in the order the pump visits them.
    ready: VecDeque<PeerId>,
}

impl Queues {
    fn enqueue(&mut self, peer: PeerId, event: PeerEvent, bytes: u64) {
        let queue = self.queues.entry(peer).or_default();
        if queue.events.is_empty() {
            self.ready.push_back(peer);
        }
        queue.bytes += bytes;
        queue.events.push_back((event, bytes));
    }

    /// Takes the head of every non-empty queue once, in visiting order.
    fn take_pass(&mut self) -> Vec<PeerEvent> {
        let mut pass = Vec::with_capacity(self.ready.len());
        for _ in 0..self.ready.len() {
            let Some(peer) = self.ready.pop_front() else {
                break;
            };
            let Some(queue) = self.queues.get_mut(&peer) else {
                continue;
            };
            if queue.parked && !queue.closing() {
                self.ready.push_back(peer);
                continue;
            }
            let Some((event, bytes)) = queue.events.pop_front() else {
                continue;
            };
            queue.bytes -= bytes;
            queue.space.notify_one();
            if !queue.events.is_empty() {
                self.ready.push_back(peer);
            } else if matches!(event, PeerEvent::Disconnected(_)) {
                self.queues.remove(&peer);
            }
            pass.push(event);
        }
        pass
    }
}

/// The readers' queues and the local pseudo-connection's, drained by the pump in fair passes.
pub struct Inbox {
    queues: Mutex<Queues>,
    ready: Notify,
    /// Told when a reader starts and stops waiting (PLAN-r3 §2.2.6).
    ledger: Option<Arc<RequestLedger>>,
    #[cfg(test)]
    hooks: InboxHooks,
}

impl Default for Inbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Inbox {
    pub fn new() -> Self {
        Self {
            queues: Mutex::default(),
            ready: Notify::new(),
            ledger: None,
            #[cfg(test)]
            hooks: InboxHooks::default(),
        }
    }

    pub fn with_ledger(ledger: Arc<RequestLedger>) -> Self {
        Self {
            ledger: Some(ledger),
            ..Self::new()
        }
    }

    fn reader_waits(&self, peer: PeerId, waits: bool) {
        if let Some(ledger) = &self.ledger {
            ledger.reader_waits(peer, waits);
        }
    }

    /// Queues a message of `bytes` wire bytes from `peer`'s reader. Waits first while the
    /// connection's queue holds more than `RECV_FLOOD_SIZE`, so a full queue stops its reader.
    /// Once `closed` is cancelled it queues without waiting. Returns whether it waited.
    pub async fn push(
        &self,
        peer: PeerId,
        mut msg: InboundMessage,
        bytes: u64,
        closed: &CancellationToken,
    ) -> bool {
        msg.wire = bytes;
        let mut waited = false;
        loop {
            let (space, started) = {
                let mut queues = self.queues.lock();
                let queue = queues.queues.entry(peer).or_default();
                let was = queue.waiting;
                if queue.bytes <= RECV_FLOOD_SIZE || closed.is_cancelled() {
                    queue.waits += u64::from(was);
                    queue.waiting = false;
                    queues.enqueue(peer, PeerEvent::Message(peer, msg), bytes);
                    drop(queues);
                    if was {
                        self.reader_waits(peer, false);
                    }
                    self.queued();
                    return waited;
                }
                queue.waits += u64::from(!was);
                queue.waiting = true;
                queue.waited = true;
                waited = true;
                (queue.space.clone(), !was)
            };
            if started {
                self.reader_waits(peer, true);
            }
            #[cfg(test)]
            self.hooks.changed.notify_waiters();
            tokio::select! {
                _ = space.notified() => {}
                _ = closed.cancelled() => {}
            }
        }
    }

    /// The connections whose reader waits for space, or waited since the last call.
    pub fn read_blocked(&self) -> HashSet<PeerId> {
        let mut queues = self.queues.lock();
        let mut blocked = HashSet::new();
        for (peer, queue) in &mut queues.queues {
            if queue.waiting || queue.waited {
                blocked.insert(*peer);
            }
            queue.waited = queue.waiting;
        }
        blocked
    }

    /// Whether `peer`'s reader waits for space.
    pub fn waiting(&self, peer: PeerId) -> bool {
        self.queues.lock().queues.get(&peer).is_some_and(|queue| queue.waiting)
    }

    /// How many times `peer`'s reader started or stopped waiting for space.
    pub fn waits(&self, peer: PeerId) -> u64 {
        self.queues.lock().queues.get(&peer).map_or(0, |queue| queue.waits)
    }

    /// Stops taking `peer`'s messages, so its reader waits once its queue is full, until
    /// `resume` or its `Disconnected` is queued.
    pub fn park(&self, peer: PeerId) {
        self.queues.lock().queues.entry(peer).or_default().parked = true;
    }

    pub fn resume(&self, peer: PeerId) {
        if let Some(queue) = self.queues.lock().queues.get_mut(&peer) {
            queue.parked = false;
        }
        self.queued();
    }

    /// Whether `peer`'s `Disconnected` is queued.
    pub fn closing(&self, peer: PeerId) -> bool {
        self.queues.lock().queues.get(&peer).is_some_and(Queue::closing)
    }

    /// Queues the connection's last event behind every message it queued. Never waits.
    pub fn disconnected(&self, peer: PeerId) {
        self.queues.lock().enqueue(peer, PeerEvent::Disconnected(peer), 0);
        self.queued();
    }

    /// Queues a message on the local pseudo-connection. Returns `false`, queuing nothing,
    /// while its queue holds [`LOCAL_QUEUE_LEN`] messages.
    pub fn push_local(&self, msg: InboundMessage) -> bool {
        let local = PeerId::synthetic(SocketAddr::from(([0, 0, 0, 0], 0)));
        let mut queues = self.queues.lock();
        if queues.queues.get(&local).is_some_and(|queue| queue.events.len() >= LOCAL_QUEUE_LEN) {
            return false;
        }
        queues.enqueue(local, PeerEvent::Message(local, msg), 0);
        drop(queues);
        self.queued();
        true
    }

    /// Takes at most one event from each non-empty queue, waiting while every queue is empty.
    /// A reader waiting on a queue it takes from resumes.
    pub async fn pass(&self) -> Vec<PeerEvent> {
        loop {
            {
                #[cfg(test)]
                let _held = self.hooks.hold.lock().await;
                let pass = self.queues.lock().take_pass();
                if !pass.is_empty() {
                    #[cfg(test)]
                    self.hooks.changed.notify_waiters();
                    return pass;
                }
            }
            self.ready.notified().await;
        }
    }

    fn queued(&self) {
        self.ready.notify_one();
        #[cfg(test)]
        self.hooks.changed.notify_waiters();
    }
}

#[cfg(test)]
#[derive(Default)]
struct InboxHooks {
    hold: tokio::sync::Mutex<()>,
    changed: Notify,
    between_reads: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(test)]
impl Inbox {
    /// Queues `event` without waiting, as a reader that skips the byte budget.
    pub(crate) fn inject(&self, event: PeerEvent) {
        let peer = match &event {
            PeerEvent::Message(peer, _) | PeerEvent::Disconnected(peer) => *peer,
        };
        self.queues.lock().enqueue(peer, event, 0);
        self.queued();
    }

    /// Runs `hook` once, at the flow controller's next point between its two reads.
    pub(crate) fn on_between_reads(&self, hook: impl FnOnce() + Send + 'static) {
        *self.hooks.between_reads.lock() = Some(Box::new(hook));
    }

    pub(crate) fn between_reads(&self) {
        let hook = self.hooks.between_reads.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Stops the pump before its next pass until the guard drops.
    pub(crate) async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.hooks.hold.lock().await
    }

    /// The wire bytes queued for `peer`.
    pub(crate) fn queued_bytes(&self, peer: PeerId) -> u64 {
        self.queues.lock().queues.get(&peer).map_or(0, |queue| queue.bytes)
    }

    /// Whether the inbox holds a queue for `peer`, which it drops once it hands out the
    /// queue's `Disconnected`.
    pub(crate) fn has_queue(&self, peer: PeerId) -> bool {
        self.queues.lock().queues.contains_key(&peer)
    }

    /// Returns once `ready` holds, re-checking after every queue change.
    pub(crate) async fn until(&self, ready: impl Fn(&Self) -> bool) {
        loop {
            let changed = self.hooks.changed.notified();
            if ready(self) {
                return;
            }
            changed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::test_socket_address;
    use dashcore::network::message::NetworkMessage;
    use futures::FutureExt;

    fn conn(addr: u8) -> PeerId {
        PeerId::for_test(test_socket_address(addr), 0)
    }

    fn ping(n: u64) -> InboundMessage {
        NetworkMessage::Ping(n).into()
    }

    /// Each event as its connection and its ping nonce, `None` for a disconnect.
    fn seen(pass: Vec<PeerEvent>) -> Vec<(PeerId, Option<u64>)> {
        pass.into_iter()
            .map(|event| match event {
                PeerEvent::Message(peer, msg) => match *msg {
                    NetworkMessage::Ping(n) => (peer, Some(n)),
                    _ => panic!("only pings are queued"),
                },
                PeerEvent::Disconnected(peer) => (peer, None),
            })
            .collect()
    }

    fn take(inbox: &Inbox) -> Vec<(PeerId, Option<u64>)> {
        seen(inbox.pass().now_or_never().expect("an event is queued"))
    }

    #[test]
    fn flooding_connection_does_not_starve_a_quiet_one() {
        let inbox = Inbox::new();
        let open = CancellationToken::new();
        let (flood, quiet) = (conn(1), conn(2));
        let size = RECV_FLOOD_SIZE / 4;
        let mut n = 0;
        while inbox.queued_bytes(flood) <= RECV_FLOOD_SIZE {
            inbox
                .push(flood, ping(n), size, &open)
                .now_or_never()
                .expect("space while within budget");
            n += 1;
        }
        let mut blocked = Box::pin(inbox.push(flood, ping(n), size, &open));
        assert!(blocked.as_mut().now_or_never().is_none(), "the flooding reader waits");
        inbox.push(quiet, ping(100), 1, &open).now_or_never().expect("the quiet queue has space");

        assert_eq!(take(&inbox), vec![(flood, Some(0)), (quiet, Some(100))]);
        blocked.now_or_never().expect("the pump's take resumed the reader");
        for k in 1..=n {
            assert_eq!(take(&inbox), vec![(flood, Some(k))], "one per pass");
        }
        assert!(inbox.pass().now_or_never().is_none(), "the pump waits when every queue is empty");
    }

    #[test]
    fn disconnect_follows_every_queued_message() {
        let inbox = Inbox::new();
        let open = CancellationToken::new();
        let (closing, other) = (conn(1), conn(2));
        for n in 0..3 {
            inbox.push(closing, ping(n), 10, &open).now_or_never().unwrap();
        }
        inbox.disconnected(closing);
        for n in 0..5 {
            inbox.push(other, ping(10 + n), 10, &open).now_or_never().unwrap();
        }
        let mut closing_seen = Vec::new();
        while let Some(pass) = inbox.pass().now_or_never() {
            closing_seen.extend(
                seen(pass).into_iter().filter(|(peer, _)| *peer == closing).map(|(_, n)| n),
            );
        }
        assert_eq!(closing_seen, vec![Some(0), Some(1), Some(2), None]);
        assert_eq!(inbox.queued_bytes(closing), 0);
    }

    #[test]
    fn local_queue_holds_64_and_refuses_the_next() {
        let inbox = Inbox::new();
        let open = CancellationToken::new();
        let local = PeerId::synthetic(SocketAddr::from(([0, 0, 0, 0], 0)));
        let peer = conn(1);
        for n in 0..LOCAL_QUEUE_LEN as u64 {
            assert!(inbox.push_local(ping(n)), "refused message {n}");
        }
        assert!(!inbox.push_local(ping(100)), "a full local queue took one more");
        inbox.push(peer, ping(10), RECV_FLOOD_SIZE * 2, &open).now_or_never().unwrap();
        assert_eq!(take(&inbox), vec![(local, Some(0)), (peer, Some(10))]);
        assert_eq!(take(&inbox), vec![(local, Some(1))]);
        assert!(inbox.push_local(ping(101)), "a taken message frees its place");
        assert!(inbox.push_local(ping(102)));
        assert!(!inbox.push_local(ping(103)));
    }

    #[test]
    fn read_blocked_counts_a_wait_that_ended_before_the_look() {
        let inbox = Inbox::new();
        let open = CancellationToken::new();
        let (peer, other) = (conn(1), conn(2));
        inbox.push(other, ping(0), 1, &open).now_or_never().unwrap();
        inbox.push(peer, ping(1), RECV_FLOOD_SIZE + 1, &open).now_or_never().unwrap();
        assert!(inbox.read_blocked().is_empty());

        let mut blocked = Box::pin(inbox.push(peer, ping(2), 1, &open));
        assert!(blocked.as_mut().now_or_never().is_none());
        assert_eq!(inbox.read_blocked(), HashSet::from([peer]), "seen while waiting");
        assert_eq!(inbox.read_blocked(), HashSet::from([peer]), "still waiting");

        take(&inbox);
        assert_eq!(blocked.now_or_never(), Some(true), "resumed after waiting");
        assert_eq!(inbox.read_blocked(), HashSet::from([peer]), "the wait ended before the look");
        assert!(inbox.read_blocked().is_empty(), "reported once after it ended");
    }
}
