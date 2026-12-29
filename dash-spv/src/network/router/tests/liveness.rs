//! The router's timer pass (SB16 S5e): ledger deadlines, the generic progress rule, subscriber
//! stalls, and the lag a routed request's timeout comes from (C19–C21, D20, S5d Opus r1 m-3).

use dashcore::network::message_qrinfo::GetQRInfo;

use super::send::{cfheaders, get_cfheaders, internal, send_to, stalled, subscription};
use super::*;

/// A connection of `conn_type` to `ip` whose peer completed the handshake at height 1.
async fn handshaken_as(r: &SpvRouter, ip: [u8; 4], conn_type: ConnectionType) -> (PeerHandle, Far) {
    let (peer, sock) = attach(r, ip, conn_type, Permissions::NONE);
    let far = Far::new(r, sock);
    far.send("version", &version_payload(r, 1));
    far.send("verack", &[]);
    until(|| peer.successfully_connected()).await;
    (peer, far)
}

/// Lets `secs` seconds pass on the paused clock while `far` pings each second, so its
/// connection makes progress in bytes but answers no request.
async fn pinging(far: &Far, secs: u64) {
    for n in 0..secs {
        far.send("ping", &n.to_le_bytes());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A `getcfheaders` the drain routes, sent to the only connection.
async fn requested(r: &SpvRouter, far: &mut Far) -> (Subscription, RequestId) {
    let sub = subscription(r, MessageType::CfHeaders);
    let id = sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| far.count("getcfheaders") == 1).await;
    (sub, id)
}

/// Answers our first ping on `peer`'s connection, as every peer legacy admits did, so a request
/// timing out kicks it as legacy's monitor, not as one whose first pong is due (DEC-2779 (2)).
async fn ponged(r: &SpvRouter, peer: &PeerHandle, far: &mut Far) {
    until(|| far.count("ping") > 0).await;
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    until(|| r.shared.conns.lock()[&peer.id()].ping_ms.is_some()).await;
}

/// Whether `addr` is backed off for about ten minutes from now.
fn backed_off(r: &SpvRouter, addr: SocketAddr) -> bool {
    let until = r.shared.backoff.lock().get(&addr).copied();
    until.is_some_and(|until| until > r.core.clock().steady() + Duration::from_secs(9 * 60))
}

fn get_qrinfo() -> NetworkMessage {
    NetworkMessage::GetQRInfo(GetQRInfo {
        base_block_hashes: vec![],
        block_request_hash: BlockHash::dummy(2),
        extra_share: false,
    })
}

/// C19: an orphan answered before its deadline leaves its connection alone.
#[tokio::test(start_paused = true)]
async fn orphan_answered_within_deadline_keeps_conn() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (_sub, id) = requested(&r, &mut fa).await;
    r.cancel(id);
    pinging(&fa, TIMEOUT.as_secs() / 2).await;
    fa.msg(cfheaders(1));
    pinging(&fa, 3 * TIMEOUT.as_secs()).await;
    assert_eq!(book_of(&r, &a).in_flight_bytes(), 0, "the orphan did not absorb its reply");
    assert!(!a.disconnect_requested(), "an answered orphan was kicked");
    assert!(r.shared.backoff.lock().is_empty());
}

/// C19: an orphan left unanswered past its deadline disconnects its connection with the
/// ten-minute back-off, never discouraging it, while the peer's bytes keep the generic rule
/// quiet. The legacy monitor kicks it as a timeout (manager.rs, `expired.unanswered`).
#[tokio::test(start_paused = true)]
async fn orphan_expiry_disconnects_without_discouraging() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut fa).await;
    let addr = addr_of(&r, &a);
    let (_sub, id) = requested(&r, &mut fa).await;
    r.cancel(id);
    pinging(&fa, TIMEOUT.as_secs() - 1).await;
    assert!(!a.disconnect_requested(), "kicked before the orphan's deadline");
    pinging(&fa, 3).await;
    assert!(a.disconnect_requested(), "an unanswered orphan was kept");
    assert!(backed_off(&r, addr), "no back-off");
    assert!(!discouraged(&r, IP), "an expiry discouraged");
}

/// C19: a first send unanswered past its deadline makes its connection a culprit, kicked with
/// the back-off and not discouraged, though its bytes keep coming, as the legacy monitor kicks
/// `expired.culprits`.
#[tokio::test(start_paused = true)]
async fn culprit_disconnected_with_backoff() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut fa).await;
    let addr = addr_of(&r, &a);
    let _request = requested(&r, &mut fa).await;
    pinging(&fa, TIMEOUT.as_secs() - 1).await;
    assert!(!a.disconnect_requested(), "kicked before its deadline");
    pinging(&fa, 3).await;
    assert!(a.disconnect_requested(), "a culprit was kept");
    assert!(backed_off(&r, addr), "no back-off");
    assert!(!discouraged(&r, IP), "a timeout discouraged");
}

/// DEC-2645 (2): a timed-out manual or local peer is disconnected, as legacy disconnects every
/// culprit, but its address is not backed off. Legacy spares only configured peers its ban
/// (`Bans::ban`); the router also spares local ones, as it does for the kick kinds.
#[tokio::test(start_paused = true)]
async fn timed_out_manual_and_local_peers_are_not_backed_off() {
    for (ip, conn_type) in
        [(IP, ConnectionType::Manual), (LOCAL, ConnectionType::OutboundFullRelay)]
    {
        let r = router();
        let (peer, mut far) = handshaken_as(&r, ip, conn_type).await;
        let _request = requested(&r, &mut far).await;
        tokio::time::sleep(TIMEOUT * 2).await;
        assert!(peer.disconnect_requested(), "{conn_type:?} kept");
        assert!(r.shared.backoff.lock().is_empty(), "{conn_type:?} backed off");
        assert!(!discouraged(&r, ip), "{conn_type:?} discouraged");
    }
}

/// D20: a read-blocked connection is skipped and its silence does not count, however long the
/// block lasts; once unblocked it has its whole timeout again. Router twin of
/// `wait_time_does_not_count_after_resume` (manager.rs:2476).
#[tokio::test(start_paused = true)]
async fn read_blocked_connection_is_not_condemned() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let _request = requested(&r, &mut fa).await;
    let id = report(&r, &a).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    tokio::time::sleep(TIMEOUT * 6).await;
    assert!(!a.disconnect_requested(), "a read-blocked connection was condemned");
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    tokio::time::sleep(TIMEOUT - Duration::from_secs(2)).await;
    assert!(!a.disconnect_requested(), "the block's time counted against it");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(a.disconnect_requested(), "silent after the block and kept");
}

/// Q4, D20: a filters slot whose deadline a reply refreshed is not condemned by the generic
/// timer, though no new bytes or settled records show the reply, as for one read earlier and
/// matched late. Past the refreshed deadline its silence counts.
#[tokio::test(start_paused = true)]
async fn refreshed_cfilters_slot_is_not_condemned_by_the_generic_timer() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let filters = subscription(&r, MessageType::CFilter);
    range(&filters, 0, 2);
    until(|| fa.count("getcfilters") == 1).await;
    tokio::time::sleep(TIMEOUT - Duration::from_secs(2)).await;
    assert!(r.shared.ledger.response(report(&r, &a).id(), &filter(0)).is_some(), "refreshed");
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(!a.disconnect_requested(), "the generic timer condemned a refreshed slot");
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(a.disconnect_requested(), "silent past the refreshed deadline and kept");
}

/// Q4, D5: an untracked `getqrinfo` follows the generic rule, as on the legacy network: a peer
/// silent with it for the timeout is kicked with the back-off, and one whose bytes keep coming
/// is kept. Router twin of `the_timeout_monitor_times_an_idle_peer_from_its_first_request`
/// (manager.rs:2637).
#[tokio::test(start_paused = true)]
async fn untracked_qrinfo_follows_the_generic_rule() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    ponged(&r, &b, &mut fb).await;
    let addr = addr_of(&r, &b);
    tokio::time::sleep(TIMEOUT * 3).await;
    assert!(!a.disconnect_requested() && !b.disconnect_requested(), "idle peers were kicked");
    for peer in [&a, &b] {
        assert!(send_to(&r, &report(&r, peer), get_qrinfo()), "sent");
    }
    assert!(r.shared.ledger.is_empty(), "the qrinfo is untracked");
    pinging(&fa, TIMEOUT.as_secs() - 1).await;
    assert!(!b.disconnect_requested(), "kicked before the generic timeout");
    pinging(&fa, 3).await;
    assert!(b.disconnect_requested(), "a silent peer with a qrinfo in flight was kept");
    assert!(backed_off(&r, addr), "no back-off");
    assert!(!a.disconnect_requested(), "a peer making progress was kicked");
}

/// C21: a subscriber that stopped taking its kinds is reported once per stall, and again only
/// after it drained and stalled anew. Router twin of
/// `subscriber_stalled_is_emitted_once_per_stall` (manager.rs:3401).
#[tokio::test(start_paused = true)]
async fn subscriber_stalled_is_emitted_once_per_stall() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let cap = SubCap {
        msgs: NonZeroUsize::MIN,
        ..SubCap::for_kind(MessageType::Inv)
    };
    let mut sub = r.subscribe(&[MessageType::Inv], cap);
    let stalls = || {
        let sent = r.shared.sent.lock();
        let stalled = |(event, _): &&(NetworkEvent, u64)| {
            *event
                == NetworkEvent::SubscriberStalled {
                    kinds: vec![MessageType::Inv],
                }
        };
        sent.iter().filter(stalled).count()
    };
    let id = report(&r, &a).id();
    for round in 0..2 {
        fa.msg(inv(2 * round));
        fa.msg(inv(2 * round + 1));
        until(|| r.shared.ledger.is_blocked(id)).await;
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(stalls(), round as usize, "reported before the stall lasted");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(stalls(), round as usize + 1, "round {round}");
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(stalls(), round as usize + 1, "one stall reported twice");
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), sub.next()).await.expect("ready");
        }
    }
}

/// S5d Opus r1 m-3: a request sent before the connection's first pong is timed from the
/// handshake's round trip, six of them for a peer 3 s away, never the 10 s floor an unmeasured
/// ping gives. Legacy gives that peer 18 s from its handshake ping (peer.rs:723-738); no legacy
/// test times a far peer.
#[tokio::test(start_paused = true)]
async fn far_peer_is_timed_by_its_handshake_round_trip() {
    let r = router();
    let (a, sock) = ordinary(&r, IP);
    let mut fa = Far::new(&r, sock);
    tokio::time::sleep(Duration::from_secs(3)).await;
    fa.send("version", &version_payload(&r, 1));
    fa.send("verack", &[]);
    until(|| a.successfully_connected()).await;
    let lag_ms = r.shared.conns.lock()[&a.id()].lag_ms;
    assert!((3000..3100).contains(&lag_ms), "lag {lag_ms} ms");
    let _request = requested(&r, &mut fa).await;
    tokio::time::sleep(TIMEOUT + Duration::from_secs(2)).await;
    assert!(!a.disconnect_requested(), "cut at the 10 s floor, before legacy's 18 s");
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(a.disconnect_requested(), "silent past legacy's 18 s and kept");
    assert_eq!(a.min_ping_us(), i64::MAX, "the request went before the first pong");
}

/// S5d Opus r1 m-3: the first pong raises the lag to its round trip, the lag legacy measures,
/// so a request routed after it gets six of them; a later, slower pong leaves it, as legacy's
/// lag is its handshake ping's alone.
#[tokio::test(start_paused = true)]
async fn first_pong_raises_the_lag() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    until(|| fa.count("ping") == 1).await;
    assert!(r.shared.conns.lock()[&a.id()].lag_ms < 100, "a fast handshake");
    clock.node.store(5, Ordering::Relaxed);
    let nonce = fa.last("ping").expect("our ping");
    fa.send("pong", &nonce);
    until(|| a.min_ping_us() != i64::MAX).await;
    assert_eq!(r.shared.conns.lock()[&a.id()].lag_ms, 5000);
    clock.node.store(5 + 3 * 60, Ordering::Relaxed);
    until(|| fa.count("ping") == 2).await;
    clock.node.store(5 + 3 * 60 + 9, Ordering::Relaxed);
    let nonce = fa.last("ping").expect("our second ping");
    fa.send("pong", &nonce);
    until(|| a.last_ping_us() == 9_000_000).await;
    assert_eq!(r.shared.conns.lock()[&a.id()].lag_ms, 5000, "a later pong moved the lag");
    let _request = requested(&r, &mut fa).await;
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert!(!a.disconnect_requested(), "cut before six of its first pong's round trips");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(a.disconnect_requested(), "silent past its 30 s and kept");
}

/// S5e neon r1 m-1: a connection's first ping goes ahead of the requests routed in the pass
/// that admits it, so the probe the lag comes from waits behind none of them.
#[tokio::test(start_paused = true)]
async fn first_ping_goes_before_the_first_routed_request() {
    let r = router();
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    let (_a, mut fa) = handshaken(&r, IP, 1).await;
    until(|| fa.count("getcfheaders") == 1).await;
    let got: Vec<_> = fa.got().iter().map(|(cmd, _)| cmd.as_str()).collect();
    let at = |name: &str| got.iter().position(|cmd| *cmd == name).expect(name);
    assert!(at("ping") < at("getcfheaders"), "{got:?}");
}

/// S5e neon r1 m-4: a wake just before the timer pass is due does not put the pass off a
/// whole tick: the drain parks only until it is due. The pass runs on whole seconds from the
/// router's start, and the request's deadline is just past 10 s.
#[tokio::test(start_paused = true)]
async fn a_wake_before_the_timer_pass_does_not_put_it_off() {
    let start = tokio::time::Instant::now();
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let _request = requested(&r, &mut fa).await;
    tokio::time::sleep_until(start + Duration::from_millis(10_500)).await;
    assert!(!a.disconnect_requested(), "kicked before its deadline");
    r.shared.wake.notify_waiters();
    tokio::time::sleep_until(start + Duration::from_millis(11_250)).await;
    assert!(a.disconnect_requested(), "the timer pass came a whole tick after the wake");
}

/// S5e neon r1 M-1: a connection whose far end closed is not judged while it waits for its
/// `finalize`, here put off for good by interrupting the core: no back-off for a clean close.
#[tokio::test(start_paused = true)]
async fn closed_connection_waiting_for_finalize_is_not_backed_off() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let _request = requested(&r, &mut fa).await;
    tokio::time::sleep(TIMEOUT - Duration::from_millis(500)).await;
    let core = r.core.clone();
    fa.sock.close();
    tokio::spawn(async move { core.interrupt() });
    tokio::time::sleep(TIMEOUT).await;
    assert!(a.disconnect_requested(), "the close was not seen");
    assert!(r.shared.conns.lock().contains_key(&a.id()), "finalized before the interrupt");
    assert!(r.shared.backoff.lock().is_empty(), "a clean close was backed off");
}

/// S5e neon r1 M-1: a connection kicked with an untracked request in flight, whose `finalize`
/// is late, here never as the core is interrupted, is not kicked again: its back-off keeps the
/// first kick's end.
#[tokio::test(start_paused = true)]
async fn kicked_connection_waiting_for_finalize_is_not_kicked_again() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut fa).await;
    let addr = addr_of(&r, &a);
    assert!(send_to(&r, &report(&r, &a), get_qrinfo()), "sent");
    tokio::time::timeout(TIMEOUT * 2, async {
        while !a.disconnect_requested() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("kicked");
    r.core.interrupt();
    let first = r.shared.backoff.lock()[&addr];
    tokio::time::sleep(TIMEOUT).await;
    assert!(r.shared.conns.lock().contains_key(&a.id()), "finalized before the interrupt");
    assert_eq!(r.shared.backoff.lock()[&addr], first, "kicked again before its finalize");
}

/// S5e neon r1 m-3: a kick drops the back-off entries that ran out.
#[tokio::test(start_paused = true)]
async fn a_kick_drops_the_back_offs_that_ran_out() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let (addr_a, addr_b) = (addr_of(&r, &a), addr_of(&r, &b));
    r.shared.kick(&r.core, &a, addr_a, "test");
    clock.steady.store(11 * 60, Ordering::Relaxed);
    r.shared.kick(&r.core, &b, addr_b, "test");
    let backoff = r.shared.backoff.lock();
    assert_eq!(backoff.keys().collect::<Vec<_>>(), [&addr_b], "a run-out back-off was kept");
}

/// The timer pass runs before the pass routes, so a request its kick frees moves to another
/// connection in that pass, without waiting for the timer.
#[tokio::test(start_paused = true)]
async fn timed_out_request_moves_in_the_kicking_pass() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let _request = requested(&r, &mut fa).await;
    let (_b, mut fb) = handshaken(&r, IP2, 1).await;
    tokio::time::timeout(TIMEOUT * 2, async {
        while !a.disconnect_requested() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("kicked");
    let start = tokio::time::Instant::now();
    yielded(|| fb.count("getcfheaders") == 1).await;
    assert_eq!(fb.count("getcfheaders"), 1, "the freed request waited for the timer");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// S5e Opus r1 m-2: a connection whose replies stop while it is paused on our own sends is
/// disconnected at its deadline with no back-off, as legacy's write-stall close gives none
/// (DEC-2645 (3)).
#[tokio::test(start_paused = true)]
async fn send_paused_connection_is_disconnected_without_back_off() {
    let r = router();
    let (a, _fa, _ours) = stalled(&r, IP).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| book_of(&r, &a).in_flight_bytes() > 0).await;
    internal(&r.core, &a, SEND_BUFFER_MAX);
    assert!(a.pause_send());
    tokio::time::sleep(TIMEOUT * 2).await;
    assert!(a.disconnect_requested(), "kept past its deadline");
    assert!(r.shared.backoff.lock().is_empty(), "backed off for our own stalled sends");
}

/// A handshaken connection that answered its first ping, whose socket takes nothing more once
/// the handshake's sends went out, with a `getcfheaders` routed to it and pending in its send
/// queue.
async fn send_starved(r: &SpvRouter) -> (PeerHandle, Subscription, MemSocket) {
    let (a, ours, theirs) =
        attach_with(r, IP, ConnectionType::OutboundFullRelay, Permissions::NONE);
    let mut far = Far::new(r, theirs);
    far.send("version", &version_payload(r, 1));
    far.send("verack", &[]);
    until(|| a.successfully_connected() && r.connected_count() == 1).await;
    ponged(r, &a, &mut far).await;
    until(|| a.send_queue_empty()).await;
    ours.set_send_budget(Some(0));
    let sub = subscription(r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| book_of(r, &a).in_flight_bytes() > 0).await;
    assert!(!a.send_queue_empty() && !a.pause_send(), "queued below the pause mark");
    (a, sub, ours)
}

/// DEC-2745 (2): a connection whose queued sends made no progress for 5 s on the steady clock
/// when its request times out is disconnected with no back-off entry, as legacy's write-stall
/// close (peer.rs `WRITE_TIMEOUT`) gives none.
#[tokio::test(start_paused = true)]
async fn stalled_send_is_disconnected_without_back_off() {
    let r = router();
    let (a, _sub, _ours) = send_starved(&r).await;
    let sent = a.send_bytes();
    tokio::time::sleep(TIMEOUT * 2).await;
    assert_eq!(a.send_bytes(), sent, "the starved socket took bytes");
    assert!(a.disconnect_requested(), "kept past its deadline");
    assert!(r.shared.backoff.lock().is_empty(), "backed off for our own stalled sends");
}

/// DEC-2745 (3): a connection whose send queue is not empty when its request times out, but
/// whose sends progressed within every 5 s, is kicked with the back-off, as legacy kicks a peer
/// that times out on a reply while its writes still go out.
#[tokio::test(start_paused = true)]
async fn progressing_send_queue_keeps_its_back_off() {
    let r = router();
    let (a, _sub, ours) = send_starved(&r).await;
    let addr = addr_of(&r, &a);
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(4)).await;
        if a.disconnect_requested() {
            break;
        }
        let sent = a.send_bytes();
        ours.set_send_budget(Some(1));
        until(|| a.send_bytes() > sent).await;
        assert!(!a.send_queue_empty(), "the queue emptied");
    }
    assert!(a.disconnect_requested(), "kept past its deadline");
    assert!(backed_off(&r, addr), "a progressing queue spared the back-off");
}

/// DEC-2750: a 6 s write stall closes the connection at the stall with no back-off entry, even
/// when its sends progress again before its request times out, as legacy's per-write 5 s close.
#[tokio::test(start_paused = true)]
async fn write_stall_closes_at_the_stall_without_back_off() {
    let r = router();
    let (a, _sub, ours) = send_starved(&r).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(a.disconnect_requested(), "kept through a 6 s write stall");
    ours.set_send_budget(None);
    tokio::time::sleep(TIMEOUT * 2).await;
    assert!(r.shared.backoff.lock().is_empty(), "backed off for a write stall");
}

/// B-1 (S6b r1): our ping, due in the pass that times out a request flushed long before, is
/// queued but not stalled, so the peer is kicked with the back-off as legacy kicks it.
#[tokio::test(start_paused = true)]
async fn ping_pushed_in_the_timeout_pass_keeps_the_back_off() {
    let start = tokio::time::Instant::now();
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, mut far) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut far).await;
    let addr = addr_of(&r, &a);
    let (_sub, _id) = requested(&r, &mut far).await;
    until(|| a.send_queue_empty()).await;
    tokio::time::sleep_until(start + Duration::from_millis(10_500)).await;
    assert!(!a.disconnect_requested(), "kicked before its deadline");
    clock.node.store(200, Ordering::Relaxed);
    tokio::time::sleep_until(start + Duration::from_millis(11_250)).await;
    assert!(a.disconnect_requested(), "not kicked by the first pass past its deadline");
    until(|| far.count("ping") == 2).await;
    assert!(backed_off(&r, addr), "a ping pushed in the timeout pass spared the back-off");
}

/// While no connection receives anything, a silent one may be our own link's: it is held for six
/// timeouts, then closed with no back-off, as legacy closes a peer whose silence no other peer
/// witnessed.
#[tokio::test(start_paused = true)]
async fn an_outage_holds_a_silent_connection_then_closes_it_without_back_off() {
    let r = router();
    r.shared.hooks.link_up.store(false, Ordering::Relaxed);
    let (a, mut far) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut far).await;
    let _request = requested(&r, &mut far).await;
    tokio::time::sleep(TIMEOUT * 6 - Duration::from_secs(1)).await;
    assert!(!a.disconnect_requested(), "closed for what may be our own outage");
    assert!(r.shared.link_looks_stalled(), "the outage went unnoticed");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(a.disconnect_requested(), "held past the bound");
    assert!(r.shared.backoff.lock().is_empty(), "backed off for a silence nobody witnessed");
    assert!(!discouraged(&r, IP));
}

/// A peer that answers slowly stays: within the timeout while our link works, and past it while
/// it is held for what may be our own outage. Such a late answer frees it for good.
#[tokio::test(start_paused = true)]
async fn a_slow_peer_that_answers_is_not_kicked() {
    let r = router();
    let (a, mut far) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut far).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    let (slow, late) = (TIMEOUT - Duration::from_secs(2), TIMEOUT + Duration::from_secs(5));
    for (n, (link_up, wait)) in
        (1..).zip([(true, slow), (true, slow), (false, late), (false, late)])
    {
        r.shared.hooks.link_up.store(link_up, Ordering::Relaxed);
        let asked = far.count("getcfheaders");
        sub.request(n, get_cfheaders(n), Priority::CfHeaders).expect("free");
        until(|| far.count("getcfheaders") > asked).await;
        tokio::time::sleep(wait).await;
        assert!(!a.disconnect_requested(), "request {n}: kicked before its answer");
        assert_eq!(r.shared.link_looks_stalled(), !link_up, "request {n}");
        far.msg(cfheaders(n));
        until(|| book_of(&r, &a).in_flight_bytes() == 0).await;
    }
    r.shared.hooks.link_up.store(true, Ordering::Relaxed);
    pinging(&far, 3 * TIMEOUT.as_secs()).await;
    assert!(!a.disconnect_requested(), "kicked for a request it answered");
    assert!(!r.shared.link_looks_stalled() && r.shared.backoff.lock().is_empty());
}

/// A peer whose one long answer takes longer than a timeout to arrive stays, and is kicked once
/// it took six (upstream #1388). Its pings, which arrive whole, prove nothing.
#[tokio::test(start_paused = true)]
async fn a_long_answer_still_arriving_is_progress_up_to_a_bound() {
    let r = router();
    let (a, mut far) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut far).await;
    let addr = addr_of(&r, &a);
    let _request = requested(&r, &mut far).await;
    let answer = far.wire("cfheaders", &vec![0; 100_000]);
    for (second, piece) in answer.chunks(1000).enumerate().take(59) {
        far.sock.inject(piece);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!a.disconnect_requested(), "kicked after {second} s of its answer");
    }
    for piece in answer[59_000..].chunks(1000).take(4) {
        far.sock.inject(piece);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(a.disconnect_requested(), "an answer that never ends was kept past the bound");
    assert!(backed_off(&r, addr));
}

/// A peer that keeps sending `headers` nobody asked for is as silent as one that sends pings: its
/// request goes to the other peer after a timeout, and it is kicked (BL-1439).
#[tokio::test(start_paused = true)]
async fn unasked_headers_keep_no_request() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    ponged(&r, &a, &mut fa).await;
    let addr = addr_of(&r, &a);
    let _request = requested(&r, &mut fa).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    ponged(&r, &b, &mut fb).await;
    for n in 0..TIMEOUT.as_secs() + 5 {
        fa.msg(NetworkMessage::Headers(vec![Header::dummy(77)]));
        fb.send("ping", &n.to_le_bytes());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(fb.count("getcfheaders"), 1, "the other peer was not asked");
    assert!(a.disconnect_requested() && backed_off(&r, addr), "kept for headers nobody asked for");
    assert!(!b.disconnect_requested());
}

/// Two connections silent at once while our link works go one request timeout apart, as legacy's.
#[tokio::test(start_paused = true)]
async fn silent_connections_are_kicked_one_per_timeout() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (b, mut fb) = handshaken(&r, IP2, 1).await;
    ponged(&r, &a, &mut fa).await;
    ponged(&r, &b, &mut fb).await;
    let addrs = [addr_of(&r, &a), addr_of(&r, &b)];
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| fa.count("getcfheaders") > 0 && fb.count("getcfheaders") > 0).await;
    let kicked = || [&a, &b].iter().filter(|p| p.disconnect_requested()).count();
    until(|| kicked() > 0).await;
    let first = tokio::time::Instant::now();
    tokio::time::sleep_until(first + TIMEOUT - Duration::from_millis(500)).await;
    assert_eq!(kicked(), 1, "two kicks within one timeout");
    tokio::time::sleep_until(first + TIMEOUT + Duration::from_secs(3)).await;
    assert_eq!(kicked(), 2, "the second silent connection was kept");
    assert!(
        addrs.into_iter().all(|addr| backed_off(&r, addr)),
        "a witnessed kick kept no back-off"
    );
}
