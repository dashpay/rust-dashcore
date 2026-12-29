//! The router's outbound path (SB16 S5d): reserved sends charged, attached, checked and pushed
//! (C10–C14, D19, D24), and the wakes that bring a request to the drain.

use std::panic::{catch_unwind, AssertUnwindSafe};

use dash_p2p::{CommandString, OutMsg};
use dashcore::hash_types::FilterHeader;
use dashcore::network::message_filter::{CFHeaders, GetCFHeaders};
use dashcore::network::message_qrinfo::GetQRInfo;
use dashcore::network::message_sml::GetMnListDiff;

use super::super::send::{under_ledger, MAX_OUT_MSG};
use super::*;
use crate::error::NetworkError;
use crate::network::costs::as_sent;
use crate::network::{FailReason, RequestFailed, INITIAL_CAP_BYTES};

pub(super) fn get_cfheaders(n: u32) -> NetworkMessage {
    NetworkMessage::GetCFHeaders(GetCFHeaders {
        filter_type: 0,
        start_height: n,
        stop_hash: BlockHash::dummy(n),
    })
}

pub(super) fn cfheaders(n: u32) -> NetworkMessage {
    NetworkMessage::CFHeaders(CFHeaders {
        filter_type: 0,
        stop_hash: BlockHash::dummy(n),
        previous_filter_header: FilterHeader::all_zeros(),
        filter_hashes: Vec::new(),
    })
}

/// A `getheaders` whose key is `n`.
fn get_headers_at(n: u32) -> NetworkMessage {
    NetworkMessage::GetHeaders(GetHeadersMessage::new(
        vec![BlockHash::dummy(n)],
        BlockHash::all_zeros(),
    ))
}

/// The router's own subscription to `kind`, whose requests wake the drain.
pub(super) fn subscription(r: &SpvRouter, kind: MessageType) -> Subscription {
    r.subscribe(&[kind], SubCap::for_kind(kind))
}

/// Stops the drain routing, so the test's own `route` calls are the only passes.
fn manual(r: &SpvRouter) {
    r.shared.hooks.manual.store(true, Ordering::Relaxed);
}

/// How many `cmd` messages `peer` has queued and not yet handed to its transport. Read with no
/// await since the push, so its writer has not run.
fn queued(peer: &PeerHandle, cmd: &str) -> usize {
    peer.queued_sends().msgs.iter().filter(|m| m.command.as_str() == cmd).count()
}

/// What a fresh book charges for `msg` as a peer with or without compressed headers receives it.
fn charge_of(r: &SpvRouter, msg: &NetworkMessage, headers2: bool) -> u64 {
    let book = CostLedger::new(r.shared.costs.clone());
    book.charge_tracked(&as_sent(msg, headers2));
    book.in_flight_bytes()
}

/// A full node's `version` at height 1 with `services`.
fn version_with(r: &SpvRouter, services: ServiceFlags) -> Vec<u8> {
    let required = ServiceFlags::NODE_COMPACT_FILTERS | ServiceFlags::NODE_BLOOM;
    super::version_with(r, 1, services | required)
}

/// The next item `sub` has ready, if it is a request's failure.
fn failure(sub: &mut Subscription) -> Option<RequestFailed> {
    match sub.next().now_or_never().flatten()? {
        Ok(Inbound::RequestFailed(failure, _)) => Some(failure),
        _ => None,
    }
}

/// D19: a `getheaders` goes to a peer that serves compressed headers as `getheaders2`, charged
/// as compressed headers before it is pushed; a peer that doesn't gets a plain `getheaders`.
#[tokio::test(start_paused = true)]
async fn getheaders_charged_and_sent_as_the_peer_receives_it() {
    let compressed = ServiceFlags::NODE_NETWORK | ServiceFlags::NODE_HEADERS_COMPRESSED;
    assert_ne!(
        charge_of(&router(), &get_headers(), true),
        charge_of(&router(), &get_headers(), false)
    );
    for (services, cmd, headers2) in
        [(compressed, "getheaders2", true), (ServiceFlags::NODE_NETWORK, "getheaders", false)]
    {
        let r = router();
        manual(&r);
        let (peer, sock) = ordinary(&r, IP);
        let mut far = Far::new(&r, sock);
        far.send("version", &version_with(&r, services));
        far.send("verack", &[]);
        until(|| r.peer_ref(&peer).is_some() && r.connected_count() == 1).await;
        let headers = subscription(&r, MessageType::Headers);
        headers.request(0, get_headers(), Priority::Headers).expect("admitted");
        r.shared.route(&r.core);
        assert_eq!(queued(&peer, cmd), 1, "{cmd}");
        assert_eq!(book_of(&r, &peer).in_flight_bytes(), charge_of(&r, &get_headers(), headers2));
        until(|| far.count(cmd) == 1).await;
    }
}

/// C10 (O13), router twin of `every_reservation_is_attached_or_unreserved` (manager.rs:3335): a
/// send reserved on a connection that closes before its push is withdrawn in the same pass, so
/// the request goes to the next connection with no charge left on the first.
#[tokio::test(start_paused = true)]
async fn every_reservation_is_attached_or_unreserved() {
    let r = router();
    manual(&r);
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    let a_book = book_of(&r, &a);
    book_of(&r, &b).charge_untracked(&NetworkMessage::GetData(vec![block(9)]));
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    let (core, closing) = (r.core.clone(), a.id());
    r.shared.hooks.send.after_attach.set(move || core.disconnect(closing, Why::Processor("test")));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(queued(&a, "getcfheaders"), 0, "pushed to a closing connection");
    assert_eq!(a_book.in_flight_bytes(), 0, "a closing connection kept its charge");
    r.shared.route(&r.core);
    until(|| fb.count("getcfheaders") == 1).await;
    assert_eq!(fa.count("getcfheaders"), 0);
}

/// The ways a reserved send's slot is resolved between `attach` and the push.
#[derive(Clone, Copy, Debug)]
enum Resolution {
    Cancel,
    Clear,
    /// Its block arrives from the connection with the first send, so the hedge is resolved.
    Elsewhere,
}

/// C11, router twin of `resolved_or_keyless_requests_are_not_pushed` (ledger.rs): a slot
/// resolved after `attach` pushes nothing, and its records are released once.
async fn resolved_before_send(resolution: Resolution) {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let (a_id, b_id) = (report(&r, &a).id(), report(&r, &b).id());
    let books = [(a_id, book_of(&r, &a)), (b_id, book_of(&r, &b))];
    let blocks = subscription(&r, MessageType::Block);
    let owed = Block::dummy(1, Vec::new());
    let request = NetworkMessage::GetData(vec![Inventory::Block(owed.block_hash())]);
    let id = blocks.request(1, request, Priority::Blocks).expect("free");
    let first = if let Resolution::Elsewhere = resolution {
        r.shared.route(&r.core);
        let first = if queued(&a, "getdata") == 1 {
            a_id
        } else {
            b_id
        };
        tokio::time::advance(Duration::from_secs(3)).await;
        Some(first)
    } else {
        None
    };
    let ledger = r.shared.ledger.clone();
    r.shared.hooks.send.after_attach.set(move || match resolution {
        Resolution::Cancel => assert!(ledger.cancel(id)),
        Resolution::Clear => ledger.clear(),
        Resolution::Elsewhere => {
            ledger.response(first.expect("sent"), &NetworkMessage::Block(owed.clone()));
        }
    });
    let before = [queued(&a, "getdata"), queued(&b, "getdata")];
    r.shared.route(&r.core);
    assert_eq!([queued(&a, "getdata"), queued(&b, "getdata")], before, "{resolution:?} pushed");
    for (_, book) in books.iter().filter(|(id, _)| Some(*id) != first) {
        assert_eq!(book.in_flight_bytes(), 0, "{resolution:?} kept a charge");
    }
}

#[tokio::test(start_paused = true)]
async fn resolved_before_send_is_not_pushed() {
    for resolution in [Resolution::Cancel, Resolution::Clear, Resolution::Elsewhere] {
        resolved_before_send(resolution).await;
    }
}

#[tokio::test(start_paused = true)]
async fn clear_before_send_is_not_pushed() {
    resolved_before_send(Resolution::Clear).await;
}

/// `finalize` running for `peer` at a send hook.
fn finalizes(r: &SpvRouter, peer: &PeerHandle) -> impl FnMut() + Send + 'static {
    let (shared, core, peer) = (r.shared.clone(), r.core.clone(), peer.clone());
    move || shared.finalize(&core, &peer)
}

/// C11: a pinned request whose connection is finalized after `attach` is not pushed and fails
/// there as `Disconnected` (O8).
#[tokio::test(start_paused = true)]
async fn finalize_before_send_is_not_pushed() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let mut headers = subscription(&r, MessageType::Headers);
    let id = headers.request_on(&report(&r, &a), 0, get_headers(), Priority::Headers).unwrap();
    r.shared.hooks.send.after_attach.set(finalizes(&r, &a));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(queued(&a, "getheaders2"), 0, "pushed after finalize");
    assert_eq!(book.in_flight_bytes(), 0);
    let failed = failure(&mut headers).expect("failed");
    assert_eq!((failed.id, failed.last), (id, FailReason::Disconnected));
}

/// C13 (M32 as O5 amends it): `finalize` between the charge and `attach`, or between `attach`
/// and the push, pushes nothing, releases the charge once and leaves the request queued.
#[tokio::test(start_paused = true)]
async fn finalize_between_charge_and_attach() {
    finalize_between(|hooks| &hooks.after_charge).await;
}

#[tokio::test(start_paused = true)]
async fn finalize_between_attach_and_push() {
    finalize_between(|hooks| &hooks.after_attach).await;
}

async fn finalize_between(hook: fn(&SendHooks) -> &Hook) {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    hook(&r.shared.hooks.send).set(finalizes(&r, &a));
    r.shared.route(&r.core);
    hook(&r.shared.hooks.send).clear();
    assert_eq!(queued(&a, "getcfheaders"), 0, "pushed after finalize");
    assert_eq!(book.in_flight_bytes(), 0, "the charge was kept");
    assert_eq!(r.shared.ledger.len(), 1, "the request left");
    let other = [Route(PeerId::for_test(SocketAddr::from((IP2, 1)), u64::MAX - 1))];
    assert_eq!(r.shared.ledger.route(&other, &r.shared.costs).len(), 1, "not queued");
}

/// Pushes a message of `bytes` to `peer` as dash-p2p's own handlers do, past the gate.
pub(super) fn internal(core: &NetCore, peer: &PeerHandle, bytes: usize) {
    core.push(peer, OutMsg::new(CommandString::from_static("filler"), vec![0; bytes]));
}

/// A send hook that pauses `peer` with one push past the send buffer.
fn pauses(r: &SpvRouter, peer: &PeerHandle) -> impl FnMut() + Send + 'static {
    let (core, peer) = (r.core.clone(), peer.clone());
    move || internal(&core, &peer, SEND_BUFFER_MAX + 1)
}

/// C13: a send the connection's check refuses, once a push has paused it, is withdrawn: nothing
/// is pushed, its charge is released and the request waits for the next pass.
#[tokio::test(start_paused = true)]
async fn gate_refusal_releases_charges() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    r.shared.hooks.send.after_attach.set(pauses(&r, &a));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert!(a.pause_send());
    assert_eq!(queued(&a, "getcfheaders"), 0, "pushed past the pause");
    assert_eq!(book.in_flight_bytes(), 0, "the refused send kept its charge");
    assert_eq!(r.shared.ledger.len(), 1);
}

/// C12, router twin of `dropped_reservation_unreserves` (ledger.rs): a route pass that unwinds
/// after `attach` drops the reservation, which withdraws the send: the request is queued again,
/// its charge is released, and a later pass sends it with only its own charge.
#[tokio::test(start_paused = true)]
async fn dropped_reservation_unreserves() {
    let r = router();
    manual(&r);
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let sub = subscription(&r, MessageType::Headers);
    sub.request(0, get_headers(), Priority::Headers).expect("free");
    r.shared.hooks.send.after_attach.set(|| panic!("the route pass unwinds"));
    let unwound = catch_unwind(AssertUnwindSafe(|| r.shared.route(&r.core)));
    assert!(unwound.is_err());
    assert_eq!(queued(&a, "getheaders2"), 0);
    assert!(book.in_flight_bytes() > 0, "released before a pass");
    // The next pass releases the withdrawn charge before it routes (neon r1 M-1), then sends.
    r.shared.route(&r.core);
    assert_eq!(queued(&a, "getheaders2"), 1, "the request was not queued again");
    assert_eq!(book.in_flight_bytes(), charge_of(&r, &get_headers(), true), "charged twice");
    until(|| fa.count("getheaders2") == 1).await;
}

/// C11, router twin of `response_after_send_is_a_normal_reply` (ledger.rs): a reply that comes
/// once the push is done, with the gate and the ledger lock dropped, answers the send.
#[tokio::test(start_paused = true)]
async fn response_after_send_is_a_normal_reply() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let a_id = report(&r, &a).id();
    let sub = subscription(&r, MessageType::Headers);
    let id = sub.request(0, get_headers(), Priority::Headers).expect("free");
    let (ledger, matched) = (r.shared.ledger.clone(), Arc::new(Mutex::new(None)));
    let seen = matched.clone();
    r.shared.hooks.send.after_send.set(move || {
        *seen.lock() = ledger.response(a_id, &NetworkMessage::Headers(Vec::new()));
    });
    r.shared.route(&r.core);
    r.shared.hooks.send.after_send.clear();
    let tag = matched.lock().take().and_then(|m| m.tag).expect("the reply matched");
    assert_eq!((tag.id, tag.last), (id, true));
}

/// C14 (M25), router twin of `charges_exact_with_other_request_charged` (manager.rs:3358): a
/// send the check refuses releases exactly its own charge, and the other request on the same
/// connection stays charged until its reply settles it.
#[tokio::test(start_paused = true)]
async fn charges_exact_with_other_request_charged() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    let other = sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("free");
    until(|| book.in_flight_bytes() > 0).await;
    let before = book.in_flight_bytes();
    manual(&r);
    let id = sub.request_on(&report(&r, &a), 1, get_cfheaders(1), Priority::CfHeaders).unwrap();
    r.shared.hooks.send.after_attach.set(pauses(&r, &a));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(book.in_flight_bytes(), before, "not exactly the refused send's charge");
    let failed = failure(&mut sub).expect("the pinned request failed");
    assert_eq!((failed.id, failed.sends, failed.last), (id, 1, FailReason::Disconnected));
    fa.msg(cfheaders(2));
    until(|| book.in_flight_bytes() == 0).await;
    assert_eq!(ready(&mut sub).and_then(|(_, tag)| tag).map(|tag| tag.id), Some(other));
}

/// D24: a pinned request whose connection left before any pass is ended by the next pass's
/// `end_pins_off` as `Disconnected`, and goes to no other connection.
#[tokio::test(start_paused = true)]
async fn pin_to_a_departed_connection_ends_at_the_next_pass() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let on_a = report(&r, &a);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    finalized(&r, &a).await;
    let id = sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    r.shared.route(&r.core);
    assert_eq!(queued(&b, "getcfheaders"), 0, "moved to B");
    let failed = failure(&mut sub).expect("failed");
    assert_eq!((failed.id, failed.sends, failed.last), (id, 0, FailReason::Disconnected));
    assert!(r.shared.ledger.is_empty());
}

/// The new wakes (S5c's carry): a request, a cancel, an answered request and `enqueue` (neon r1
/// m-1) each end the drain's park, so a request or a keyless message goes with no timer wake.
#[tokio::test(start_paused = true)]
async fn requests_cancels_and_answers_wake_the_drain() {
    let r = router();
    let (_a, mut fa) = handshaken(&r, IP, 1).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    let woken = |step: &dyn Fn()| {
        let notified = r.shared.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        step();
        notified.now_or_never().is_some()
    };
    let request = || assert!(sub.request(1, get_cfheaders(1), Priority::CfHeaders).is_ok());
    assert!(woken(&request), "request");
    let start = tokio::time::Instant::now();
    yielded(|| fa.count("getcfheaders") == 1).await;
    assert_eq!(fa.count("getcfheaders"), 1, "the request waited for the timer");
    assert_eq!(start.elapsed(), Duration::ZERO);
    let id = sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("free");
    assert!(woken(&|| r.cancel(id)), "cancel");
    assert!(woken(&|| r.request_answered(id)), "request_answered");
    assert!(woken(&|| assert!(r.enqueue(txs(1)))), "enqueue");
    let start = tokio::time::Instant::now();
    yielded(|| fa.count("getdata") == 1).await;
    assert_eq!(fa.count("getdata"), 1, "the keyless message waited for the timer");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// What `peer`'s send side holds as dash-p2p charges it against `fPauseSend`: its queue and its
/// transport.
fn queue_bytes(peer: &PeerHandle) -> usize {
    let sends = peer.queued_sends();
    sends.memusage + sends.transport_memusage
}

/// The internal pushes the gate does not see, bounded by PLAN-r3 §2.5.4's `H_int` (R8). The M33
/// test measures the handshake's.
const H_INT: usize = 4096;

/// §2.5.4's bound on what one connection's send side holds.
const BOUND: usize = SEND_BUFFER_MAX + MAX_OUT_MSG + H_INT;

/// An untracked `getdata` for `n` transactions: 36 bytes each and the count's 3.
fn txs(n: usize) -> NetworkMessage {
    NetworkMessage::GetData(vec![Inventory::Transaction(Txid::all_zeros()); n])
}

/// The largest message an external push may carry.
fn maximal() -> NetworkMessage {
    txs((MAX_OUT_MSG - 3) / 36)
}

/// A handshaken connection whose socket takes nothing more from the router, with its far end.
pub(super) async fn stalled(r: &SpvRouter, ip: [u8; 4]) -> (PeerHandle, Far, MemSocket) {
    let (peer, ours, theirs) =
        attach_with(r, ip, ConnectionType::OutboundFullRelay, Permissions::NONE);
    ours.set_send_budget(Some(0));
    let far = Far::new(r, theirs);
    far.send("version", &version_payload(r, 1));
    far.send("verack", &[]);
    until(|| peer.successfully_connected() && r.peer_ref(&peer).is_some()).await;
    until(|| r.connected_peers().contains(&addr_of(r, &peer))).await;
    (peer, far, ours)
}

/// Fills `peer`'s send side, past the gate, to within 16 bytes under `target`.
fn fill_to(r: &SpvRouter, peer: &PeerHandle, target: usize) {
    let need = target - queue_bytes(peer) - 56;
    internal(&r.core, peer, need / 16 * 16 - 16);
    assert!(
        !peer.pause_send() && target - queue_bytes(peer) < 16,
        "filled to {}",
        queue_bytes(peer)
    );
}

pub(super) fn send_to(r: &SpvRouter, peer: &PeerRef, msg: NetworkMessage) -> bool {
    r.send_to(peer, msg).now_or_never().expect("send_to never waits")
}

/// C11 (O5), neon r1 M-3: a gate taken in a ledger callback the router runs, here
/// `end_pins_off`'s, trips the debug assertion, and the mark clears on the unwind. A route pass
/// takes each gate before the ledger lock.
#[tokio::test(start_paused = true)]
async fn no_gate_under_ledger() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    let on_a = report(&r, &a);
    sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    let out = r.shared.outs(&r.core).pop().expect("A");
    let nested = catch_unwind(AssertUnwindSafe(|| {
        under_ledger(|| {
            r.shared.ledger.end_pins_off(|_| {
                drop(out.gate());
                true
            })
        })
    }));
    let message = nested.expect_err("a gate under the ledger lock passed");
    assert_eq!(message.downcast_ref::<&str>(), Some(&"a send gate taken under the ledger lock"));
    let after = catch_unwind(AssertUnwindSafe(|| drop(out.gate())));
    assert!(after.is_ok(), "the mark outlived the unwind");
    let pass = catch_unwind(AssertUnwindSafe(|| r.shared.route(&r.core)));
    assert!(pass.is_ok(), "the pass took a gate under the ledger lock");
    assert_eq!(queued(&a, "getcfheaders"), 1);
}

/// C15 (M26): sixteen callers, more than SPV has managers, push maximal messages to a connection
/// whose socket takes nothing. The gate admits one at a time, so only one push crosses
/// `fPauseSend` and every later one is refused; a message over `MAX_OUT_MSG` is never pushed.
#[tokio::test(start_paused = true)]
async fn more_callers_than_managers_against_paused_socket() {
    let r = router();
    let (a, _fa, _ours) = stalled(&r, IP).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let on_a = report(&r, &a);
    assert!(!send_to(&r, &report(&r, &b), txs(MAX_OUT_MSG / 36 + 1)), "oversized");
    r.shared.hooks.send.after_check.set(|| (0..1000).for_each(|_| std::thread::yield_now()));
    let accepted = AtomicU64::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                for _ in 0..4 {
                    if send_to(&r, &on_a, maximal()) {
                        accepted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    r.shared.hooks.send.after_check.clear();
    assert!(a.pause_send());
    assert_eq!(accepted.load(Ordering::Relaxed), 1, "more than one push crossed the pause");
    assert!(queue_bytes(&a) <= BOUND, "{} bytes queued past the bound", queue_bytes(&a));
}

/// C15 (M26, M33): a route pass whose first push pauses the connection pushes no more to it:
/// the rest of its batch is withdrawn with their charges, and the drain sends them once the
/// writer's wake says the connection is unpaused.
#[tokio::test(start_paused = true)]
async fn route_batch_crosses_pause_midway() {
    let r = router();
    let (a, mut fa, ours) = stalled(&r, IP).await;
    let book = book_of(&r, &a);
    fill_to(&r, &a, SEND_BUFFER_MAX);
    let sub = subscription(&r, MessageType::CfHeaders);
    for n in 1..=3 {
        sub.request(n, get_cfheaders(n), Priority::CfHeaders).expect("free");
    }
    r.shared.route(&r.core);
    assert!(a.pause_send());
    assert_eq!(queued(&a, "getcfheaders"), 1, "pushed past the pause");
    assert_eq!(book.in_flight_bytes(), charge_of(&r, &get_cfheaders(1), true), "kept a charge");
    assert_eq!(r.shared.ledger.len(), 3);
    ours.set_send_budget(None);
    until(|| fa.count("getcfheaders") == 3).await;
}

/// C15 (M26): a reservation the gate refuses is withdrawn, not failed: it does not count toward
/// `MAX_SENDS`, so the request still gets three sends. Router twin of the ledger's
/// `refused_reservation`-style `unreserve` test (ledger.rs, "the withdrawn send did not count").
#[tokio::test(start_paused = true)]
async fn refused_reservation_is_withdrawn() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    let id = sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    r.shared.hooks.send.after_attach.set(pauses(&r, &a));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(queued(&a, "getcfheaders"), 0);
    assert_eq!(book.in_flight_bytes(), 0);
    let routes = [Route(report(&r, &a).id())];
    for n in 0..3 {
        assert!(failure(&mut sub).is_none(), "failed after {n} sends");
        let send = r.shared.ledger.route(&routes, &r.shared.costs).remove(0);
        let attempt = send.1;
        sent(&r, &a, send);
        r.shared.ledger.unmark_sent(attempt);
    }
    let failed = failure(&mut sub).expect("failed after three sends");
    assert_eq!((failed.id, failed.sends), (id, 3), "the withdrawn send counted");
}

/// C15 (M33): an internal push that crosses `fPauseSend` between an external push's check and
/// the push leaves the send side within the bound, and the next external push is refused. The
/// handshake's own internal pushes, measured here, are `H_int`.
#[tokio::test(start_paused = true)]
async fn internal_ping_crosses_threshold_inside_external_window() {
    let r = router();
    let (a, _fa, _ours) = stalled(&r, IP).await;
    let handshake = queue_bytes(&a);
    println!("H_int measured: {handshake} bytes for the handshake's pushes");
    assert!(handshake < H_INT, "H_int {handshake}");
    fill_to(&r, &a, SEND_BUFFER_MAX);
    let pings = queued(&a, "ping");
    let (core, peer) = (r.core.clone(), a.clone());
    r.shared.hooks.send.after_check.set(move || {
        core.push(&peer, OutMsg::new(CommandString::from_static("ping"), vec![7; 8]));
    });
    let on_a = report(&r, &a);
    assert!(send_to(&r, &on_a, maximal()), "the admitted push was dropped");
    r.shared.hooks.send.after_check.clear();
    assert!(a.pause_send());
    assert_eq!((queued(&a, "ping"), queued(&a, "getdata")), (pings + 1, 1));
    assert!(queue_bytes(&a) <= BOUND, "{} bytes queued past the bound", queue_bytes(&a));
    assert!(!send_to(&r, &on_a, txs(1)), "pushed past the pause");
}

/// Every message kind a reply to which could settle a ledger slot (PLAN-r3 O8–O11).
fn tracked_kinds() -> Vec<NetworkMessage> {
    let locator = |hashes| GetHeadersMessage::new(hashes, BlockHash::dummy(0));
    vec![
        NetworkMessage::GetHeaders(locator(vec![BlockHash::dummy(1)])),
        NetworkMessage::GetHeaders2(locator(vec![])),
        get_cfheaders(1),
        NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: 1,
            stop_hash: BlockHash::dummy(9),
        }),
        NetworkMessage::GetData(vec![block(1)]),
        NetworkMessage::GetData(vec![Inventory::CompactBlock(BlockHash::dummy(1))]),
        NetworkMessage::GetData(vec![block(1), Inventory::Transaction(Txid::all_zeros())]),
    ]
}

/// C16, router twin of `untracked_paths_refuse_tracked_kinds` (manager.rs:1758): `send_to`,
/// `broadcast` and `enqueue` refuse every tracked kind with the legacy shapes (D3), pushing and
/// charging nothing; `getmnlistd` and `getqrinfo` pass on all three, charged untracked (D5).
#[tokio::test(start_paused = true)]
async fn untracked_paths_refuse_tracked_kinds() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (on_a, book) = (report(&r, &a), book_of(&r, &a));
    let sends = || a.queued_sends().msgs.len();
    let before = sends();
    for msg in tracked_kinds() {
        assert!(!send_to(&r, &on_a, msg.clone()), "send_to {msg:?}");
        let refused = r.broadcast(msg.clone()).now_or_never().expect("never waits");
        assert!(matches!(refused, Err(NetworkError::ProtocolError(_))), "broadcast {msg:?}");
        assert!(!r.enqueue(msg.clone()), "enqueue {msg:?}");
    }
    assert_eq!((sends(), book.in_flight_bytes()), (before, 0), "a refused kind was pushed");
    let mnlistd = NetworkMessage::GetMnListD(GetMnListDiff {
        base_block_hash: BlockHash::dummy(0),
        block_hash: BlockHash::dummy(1),
    });
    let qrinfo = NetworkMessage::GetQRInfo(GetQRInfo {
        base_block_hashes: vec![],
        block_request_hash: BlockHash::dummy(2),
        extra_share: false,
    });
    for msg in [mnlistd, qrinfo] {
        let charged = book.in_flight_bytes();
        assert!(send_to(&r, &on_a, msg.clone()), "send_to {msg:?}");
        assert!(book.in_flight_bytes() > charged, "{msg:?} was not charged");
        r.broadcast(msg.clone()).now_or_never().expect("never waits").expect("broadcast");
        assert!(r.enqueue(msg));
    }
    assert_eq!(sends(), before + 4);
    assert!(book.in_flight_bytes() >= INITIAL_CAP_BYTES, "the untracked charges fill A's cap");
    r.shared.route(&r.core);
    let kept = (sends(), r.shared.keyless.lock().0.len());
    assert_eq!(kept, (before + 4, 2), "the keyless queue went to a connection over its cap");
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    r.shared.route(&r.core);
    let drained = (queued(&b, "getmnlistd"), queued(&b, "getqrinfo"));
    assert_eq!(drained, (1, 1), "the keyless queue skips a connection over its cap");
    assert!(r.shared.keyless.lock().0.is_empty());
}

/// C16, router twin of `request_on_never_moves` (manager.rs:3285): a pinned request is sent only
/// to its connection, whose reply alone answers it; refused at the gate, it fails there as
/// `Disconnected` after one send and goes to no other connection (O8).
#[tokio::test(start_paused = true)]
async fn request_on_never_moves() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    let mut headers = subscription(&r, MessageType::Headers);
    let later = BlockHash::dummy(2);
    let ask = GetHeadersMessage::new(vec![BlockHash::dummy(1), later], BlockHash::all_zeros());
    let on_a = report(&r, &a);
    let id = headers.request_on(&on_a, 1, NetworkMessage::GetHeaders(ask), Priority::Headers);
    let id = id.expect("free");
    until(|| fa.count("getheaders2") == 1).await;
    assert_eq!(fb.count("getheaders2"), 0);
    let reply = NetworkMessage::Headers(Header::dummy_chain(1, later));
    for (far, expected) in [(&fb, None), (&fa, Some(id))] {
        far.msg(reply.clone());
        let mut got = None;
        until(|| {
            got = got.take().or_else(|| ready(&mut headers));
            got.is_some()
        })
        .await;
        assert_eq!(got.and_then(|(_, tag)| tag).map(|tag| tag.id), expected);
    }
    r.request_answered(id);

    manual(&r);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    let id = sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    r.shared.hooks.send.after_attach.set(pauses(&r, &a));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    r.shared.route(&r.core);
    assert_eq!((queued(&a, "getcfheaders"), queued(&b, "getcfheaders")), (0, 0), "moved");
    let failed = failure(&mut sub).expect("failed at the gate");
    assert_eq!((failed.id, failed.sends, failed.last), (id, 1, FailReason::Disconnected));
    assert!(r.shared.ledger.is_empty());
}

/// C17 (O8): a tracked `getheaders` S is sent on C, a peer without compressed headers whose
/// empty `headers` answers a plain `getheaders`; the out-of-band `getheaders` is refused, and
/// the announcement goes as C's pinned slot A. C's two empty `headers` answer S, then A; the same
/// with the announcement pushed first. Neither reply settles the other's slot.
#[tokio::test(start_paused = true)]
async fn out_of_band_getheaders_cannot_steal_a_reply() {
    for announced_first in [false, true] {
        let r = router();
        manual(&r);
        let (c, sock) = ordinary(&r, IP);
        let fc = Far::new(&r, sock);
        fc.send("version", &version_with(&r, ServiceFlags::NODE_NETWORK));
        fc.send("verack", &[]);
        until(|| r.peer_ref(&c).is_some() && r.connected_count() == 1).await;
        let on_c = report(&r, &c);
        let mut headers = subscription(&r, MessageType::Headers);
        assert!(!send_to(&r, &on_c, get_headers_at(9)), "the out-of-band getheaders went");
        let mut order = Vec::new();
        for announce in [announced_first, !announced_first] {
            let id = if announce {
                headers.request_on(&on_c, 0, get_headers_at(2), Priority::Headers)
            } else {
                headers.request(0, get_headers_at(1), Priority::Headers)
            };
            order.push(id.expect("free"));
            r.shared.route(&r.core);
        }
        assert_eq!(queued(&c, "getheaders"), 2);
        let mut tags = Vec::new();
        for _ in 0..2 {
            fc.msg(NetworkMessage::Headers(Vec::new()));
            let mut got = None;
            until(|| {
                got = got.take().or_else(|| ready(&mut headers));
                got.is_some()
            })
            .await;
            tags.push(got.and_then(|(_, tag)| tag).map(|tag| tag.id));
        }
        assert_eq!(tags, order.into_iter().map(Some).collect::<Vec<_>>(), "{announced_first}");
    }
}

/// C18 (§2.5.4): what dash-p2p's handlers push while the drain processes one connection's
/// messages (`pong`, `addr` relay, the handshake) goes only to that connection.
#[tokio::test(start_paused = true)]
async fn dash_p2p_calls_push_only_to_their_connection() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    until(|| b.send_queue_empty()).await;
    let seen = fb.got().len();
    let now = r.core.clock().node_now().0 as u32;
    let from = pops(&r, &a);
    fa.send("addr", &addr_payload(5, now));
    fa.send("getaddr", &[]);
    fa.send("ping", &7u64.to_le_bytes());
    taken(&r, &a, from, 3).await;
    assert_eq!(fa.count("pong"), 1);
    let (c, sc) = ordinary(&r, [9, 9, 9, 9]);
    let mut fc = Far::new(&r, sc);
    fc.send("version", &version_payload(&r, 1));
    fc.send("verack", &[]);
    until(|| c.successfully_connected()).await;
    until(|| fc.count("sendheaders2") == 1).await;
    assert!(b.send_queue_empty());
    assert_eq!(fb.got().len(), seen, "B got another connection's pushes");
}

/// The S5b carry (Opus r1): the drain takes nothing from a connection paused on its sends, and
/// takes its message as soon as the writer's wake says it is unpaused, with no timer wake.
#[tokio::test(start_paused = true)]
async fn drain_skips_a_send_paused_connection_until_the_writer_wakes_it() {
    let r = router();
    let (a, fa, ours) = stalled(&r, IP).await;
    internal(&r.core, &a, SEND_BUFFER_MAX);
    assert!(a.pause_send());
    let from = pops(&r, &a);
    fa.send("ping", &7u64.to_le_bytes());
    until(|| fa.sock.in_flight() == 0 && !a.recv_queue_empty()).await;
    NetEvents::wake(&*r.shared);
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(pops(&r, &a), from, "a paused connection was read");
    let start = tokio::time::Instant::now();
    ours.set_send_budget(None);
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(pops(&r, &a), from + 1, "the writer's wake did not reach the drain");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// The S5b carry: the drain takes nothing from a connection marked to disconnect, though its
/// message is queued and nothing else keeps it.
#[tokio::test(start_paused = true)]
async fn drain_skips_a_disconnecting_connection() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (id, now) = (report(&r, &a).id(), r.core.clock().steady());
    r.shared.ledger.block(id, BlockReason::Park, now);
    fa.send("ping", &7u64.to_le_bytes());
    until(|| fa.sock.in_flight() == 0 && !a.recv_queue_empty()).await;
    let from = pops(&r, &a);
    r.core.disconnect(a.id(), Why::Processor("test"));
    r.shared.ledger.unblock(id, BlockReason::Park, now);
    NetEvents::wake(&*r.shared);
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(pops(&r, &a), from, "a disconnecting connection was read");
}

/// A route pass leaves a connection paused on its sends out: a request pinned to it is not
/// refused at the gate but waits, and goes as soon as the writer's wake says it is unpaused.
#[tokio::test(start_paused = true)]
async fn pinned_request_waits_out_a_send_pause() {
    let r = router();
    let (a, mut fa, ours) = stalled(&r, IP).await;
    internal(&r.core, &a, SEND_BUFFER_MAX);
    assert!(a.pause_send());
    let mut sub = subscription(&r, MessageType::CfHeaders);
    let on_a = report(&r, &a);
    sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    r.shared.route(&r.core);
    assert!(failure(&mut sub).is_none(), "refused while paused");
    assert_eq!((queued(&a, "getcfheaders"), r.shared.ledger.len()), (0, 1));
    ours.set_send_budget(None);
    until(|| fa.count("getcfheaders") == 1).await;
    assert!(failure(&mut sub).is_none());
}

/// C11 (O5): a route pass takes the connection's gate before its open check, so an external push
/// in its own check-to-push window keeps the routed send out: one push crosses `fPauseSend`, and
/// the routed one is withdrawn, not failed.
#[tokio::test(start_paused = true)]
async fn routed_push_waits_for_an_external_push_in_its_window() {
    let r = router();
    manual(&r);
    let (a, _fa, _ours) = stalled(&r, IP).await;
    fill_to(&r, &a, SEND_BUFFER_MAX);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    let (attached, routed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let flag = attached.clone();
    r.shared.hooks.send.after_attach.set(move || flag.store(true, Ordering::Release));
    let flag = routed.clone();
    r.shared.hooks.send.after_send.set(move || flag.store(true, Ordering::Release));
    let pass = Arc::new(Mutex::new(None));
    let (shared, core, started) = (r.shared.clone(), r.core.clone(), pass.clone());
    r.shared.hooks.send.after_check.set(move || {
        let (shared, core) = (shared.clone(), core.clone());
        let pass = std::thread::spawn(move || shared.route(&core));
        // `after_attach` runs one step before the pass takes the gate. A pass waiting on the
        // gate can signal nothing, so only an ungated one sets `routed` within the spin. A pass
        // that ends or panics first ends the wait, and the join below reports it.
        while !attached.load(Ordering::Acquire) && !pass.is_finished() {
            std::thread::yield_now();
        }
        for _ in 0..10_000 {
            if routed.load(Ordering::Acquire) || pass.is_finished() {
                break;
            }
            std::thread::yield_now();
        }
        *started.lock() = Some(pass);
    });
    assert!(send_to(&r, &report(&r, &a), txs(1)), "the external push was refused");
    r.shared.hooks.send.after_check.clear();
    pass.lock().take().expect("a route pass").join().expect("the route pass");
    r.shared.hooks.send.after_attach.clear();
    r.shared.hooks.send.after_send.clear();
    assert!(a.pause_send());
    let pushed = (queued(&a, "getdata"), queued(&a, "getcfheaders"));
    assert_eq!(pushed, (1, 0), "both pushes crossed the pause");
    assert!(failure(&mut sub).is_none(), "the withdrawn send failed");
    assert_eq!(r.shared.ledger.len(), 1);
}

/// Whether `step` wakes the drain.
fn woken(r: &SpvRouter, step: impl FnOnce()) -> bool {
    let notified = r.shared.wake.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    step();
    notified.now_or_never().is_some()
}

fn get_mnlistd(n: u32) -> NetworkMessage {
    NetworkMessage::GetMnListD(GetMnListDiff {
        base_block_hash: BlockHash::dummy(0),
        block_hash: BlockHash::dummy(n),
    })
}

/// Cancels `id` from the first `after_attach` on, so its charge is released inside the pass.
fn cancel_once(r: &SpvRouter, id: RequestId) -> impl FnMut() + Send + 'static {
    let (ledger, mut id) = (r.shared.ledger.clone(), Some(id));
    move || {
        if let Some(id) = id.take() {
            ledger.cancel(id);
        }
    }
}

/// Neon r1 M-1: a pass releases the charges resolved inside it before the keyless queue, as the
/// legacy `route_ledger` releases before `route_keyless`, so a keyless message queued behind a
/// connection over its cap goes in that pass. (The release before routing is pinned by
/// `dropped_reservation_unreserves`.)
#[tokio::test(start_paused = true)]
async fn released_charge_frees_room_in_the_same_pass() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let book = book_of(&r, &a);
    let headers = subscription(&r, MessageType::Headers);
    let id = headers.request(0, get_headers_at(1), Priority::Headers).expect("free");
    headers.request(0, get_headers_at(2), Priority::Headers).expect("free");
    assert!(r.enqueue(txs(1)));
    let fills = 2 * charge_of(&r, &get_headers(), true);
    assert!(fills >= INITIAL_CAP_BYTES, "two getheaders2 fill A's cap");
    r.shared.hooks.send.after_attach.set(cancel_once(&r, id));
    r.shared.route(&r.core);
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(queued(&a, "getheaders2"), 1, "only the live request goes");
    assert_eq!(queued(&a, "getdata"), 1, "the released charge waited for the next pass");
    assert!(book.in_flight_bytes() < fills);
}

/// Neon r1 M-1: a charge released inside a pass, after its routes were chosen, wakes the drain
/// while work is left, so the request that charge kept off its connection goes with no timer.
#[tokio::test(start_paused = true)]
async fn release_within_a_pass_wakes_the_drain() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let headers = subscription(&r, MessageType::Headers);
    let id = headers.request(0, get_headers_at(1), Priority::Headers).expect("free");
    headers.request(0, get_headers_at(2), Priority::Headers).expect("free");
    headers.request(0, get_headers_at(3), Priority::Headers).expect("free");
    r.shared.hooks.send.after_attach.set(cancel_once(&r, id));
    assert!(woken(&r, || r.shared.route(&r.core)), "the freed room waited for the timer");
    r.shared.hooks.send.after_attach.clear();
    assert_eq!(queued(&a, "getheaders2"), 1, "all three reservations fit the cap");
    assert!(!woken(&r, || r.shared.route(&r.core)), "a pass with no release woke the drain");
    assert_eq!(queued(&a, "getheaders2"), 2);
}

/// Neon r1 M-2: `finalize` wakes the drain, as the legacy `Disconnected` arm does, so a request
/// its connection carried goes to another with no timer tick.
#[tokio::test(start_paused = true)]
async fn finalize_wakes_the_drain_to_route_elsewhere() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let filters = subscription(&r, MessageType::CfHeaders);
    filters.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| fa.count("getcfheaders") == 1).await;
    let (_b, mut fb) = handshaken(&r, IP2, 1).await;
    assert!(woken(&r, || r.shared.finalize(&r.core, &a)), "finalize");
    let start = tokio::time::Instant::now();
    yielded(|| fb.count("getcfheaders") == 1).await;
    assert_eq!(fb.count("getcfheaders"), 1, "the request waited for the timer");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// Neon r1 M-2: a request pinned to a connection that `finalize` resolves fails as
/// `Disconnected` at the next pass, which the finalize's wake starts with no timer tick.
#[tokio::test(start_paused = true)]
async fn pin_to_a_finalized_connection_fails_at_once() {
    let r = router();
    let (a, _fa, _ours) = stalled(&r, IP).await;
    internal(&r.core, &a, SEND_BUFFER_MAX);
    let mut sub = subscription(&r, MessageType::CfHeaders);
    let on_a = report(&r, &a);
    let id = sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    yielded(|| false).await;
    assert!(failure(&mut sub).is_none(), "failed while A was live");
    let start = tokio::time::Instant::now();
    r.shared.finalize(&r.core, &a);
    let mut failed = None;
    yielded(|| {
        failed = failed.take().or_else(|| failure(&mut sub));
        failed.is_some()
    })
    .await;
    let failed = failed.expect("the pin waited for the timer");
    assert_eq!((failed.id, failed.last), (id, FailReason::Disconnected));
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// Neon r1 m-1, router twin of `enqueue_bounds_the_keyless_queue_and_routes_it_in_order`
/// (manager.rs:1837): the keyless queue takes 256 messages or 1 MiB, and a pass sends from its
/// front, each message to the open connection under its cap with the least in flight.
#[tokio::test(start_paused = true)]
async fn enqueue_bounds_the_keyless_queue_and_routes_it_in_order() {
    let r = router();
    manual(&r);
    assert!(r.enqueue(txs(20_000)));
    assert!(!r.enqueue(txs(10_000)), "the queue passed 1 MiB");
    r.shared.keyless.lock().0.clear();
    for n in 0..256 {
        assert!(r.enqueue(get_mnlistd(n)));
    }
    assert!(!r.enqueue(get_mnlistd(256)), "the queue passed 256 messages");
    r.shared.keyless.lock().0.clear();
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let (on_a, on_b) = (book_of(&r, &a), book_of(&r, &b));
    for _ in 0..10 {
        assert!(r.enqueue(txs(1)));
    }
    r.shared.route(&r.core);
    assert!(r.shared.keyless.lock().0.is_empty());
    let loads = (on_a.in_flight_bytes(), on_b.in_flight_bytes());
    assert!(loads.0 > 0 && loads.0 == loads.1, "unbalanced: {loads:?}");
    for n in 0..100 {
        assert!(r.enqueue(get_mnlistd(n)));
    }
    r.shared.route(&r.core);
    let sent = 100 - r.shared.keyless.lock().0.len() as u32;
    let next = r.shared.keyless.lock().0.front().map(|queued| queued.0.clone());
    assert_eq!(next, Some(get_mnlistd(sent)), "the queue's order after {sent} sends");
}

/// Neon r1 m-1: `broadcast`'s two `ConnectionFailed` errors keep the legacy text (D3,
/// manager.rs:491-512): no admitted connection, and every push refused.
#[tokio::test(start_paused = true)]
async fn broadcast_failures_keep_the_legacy_shapes() {
    let r = router();
    let failed = |r: &SpvRouter| match r.broadcast(txs(1)).now_or_never().expect("never waits") {
        Err(NetworkError::ConnectionFailed(text)) => text,
        other => panic!("not a connection failure: {other:?}"),
    };
    assert_eq!(failed(&r), "No connected peers");
    let (a, _fa, _ours) = stalled(&r, IP).await;
    internal(&r.core, &a, SEND_BUFFER_MAX);
    assert_eq!(failed(&r), "All broadcast sends failed");
}

/// Neon r1 m-1 and m-2: a keyless message the gate refuses, because its connection paused
/// between the pass's choice and the gate, goes back to the front of the queue, and the pass
/// gives it to the next open connection, as the legacy `route_keyless` does after a failed write.
#[tokio::test(start_paused = true)]
async fn refused_keyless_message_goes_to_the_next_open_connection() {
    refused_keyless_message(true).await;
}

/// Opus r1 n-4, router twin of `a_failed_keyless_write_is_requeued` (manager.rs:2552): with one
/// connection, the refused message stays at the front of the queue.
#[tokio::test(start_paused = true)]
async fn refused_keyless_message_is_requeued() {
    refused_keyless_message(false).await;
}

async fn refused_keyless_message(with_b: bool) {
    let r = router();
    manual(&r);
    let (a, _fa, _ours) = stalled(&r, IP).await;
    let b = match with_b {
        true => Some(handshaken(&r, IP2, 1).await),
        false => None,
    };
    if let Some((b, _)) = &b {
        assert!(send_to(&r, &report(&r, b), txs(1)), "B carries a little");
    }
    fill_to(&r, &a, SEND_BUFFER_MAX);
    assert!(r.enqueue(get_mnlistd(1)));
    let pass = Arc::new(Mutex::new(None));
    let mut once = Some((r.shared.clone(), r.core.clone(), pass.clone()));
    r.shared.hooks.send.after_check.set(move || {
        let Some((shared, core, started)) = once.take() else {
            return;
        };
        let queue = shared.clone();
        let pass = std::thread::spawn(move || shared.route(&core));
        // The pass took the message for A, the least loaded, and now waits on A's gate; a pass
        // that ends or panics first ends the wait, and the join below reports it.
        while !queue.keyless.lock().0.is_empty() && !pass.is_finished() {
            std::thread::yield_now();
        }
        *started.lock() = Some(pass);
    });
    assert!(send_to(&r, &report(&r, &a), txs(1)), "the external push was refused");
    r.shared.hooks.send.after_check.clear();
    pass.lock().take().expect("a route pass").join().expect("the route pass");
    assert!(a.pause_send());
    assert_eq!(queued(&a, "getmnlistd"), 0, "pushed past the pause");
    let front = r.shared.keyless.lock().0.front().map(|queued| queued.0.clone());
    match &b {
        Some((b, _)) => {
            assert_eq!(queued(b, "getmnlistd"), 1, "the refused message did not go to B");
            assert_eq!(front, None);
        }
        None => assert_eq!(front, Some(get_mnlistd(1)), "the refused message left the queue"),
    }
}

/// Opus r1 m-1: a pass whose table predates a connection's disconnect mark still offers it to
/// the ledger, which reserves nothing on it, so the request goes to the other connection.
#[tokio::test(start_paused = true)]
async fn stale_pass_reserves_nothing_on_a_marked_connection() {
    let r = router();
    manual(&r);
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    book_of(&r, &b).charge_untracked(&NetworkMessage::GetData(vec![block(9)]));
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    let conn = |peer: &PeerHandle| r.shared.conns.lock().get(&peer.id()).map(|c| c.id);
    let (a_conn, b_conn) = (conn(&a).expect("A tracked"), conn(&b).expect("B tracked"));
    let stale = r.shared.outs(&r.core);
    r.core.disconnect(a.id(), Why::Processor("test"));
    let routed: Vec<_> = r.shared.ledger.route(&stale, &r.shared.costs);
    let on: Vec<_> = routed.iter().map(|(conn, _, _)| *conn).collect();
    assert!(stale.iter().any(|out| out.id == a_conn), "the pass predates the mark");
    assert_eq!(on, vec![b_conn], "reserved on the marked connection");
}
