//! The router's peer supervisor (SB16 S6d, C6, D10, D11): the bad-lag rule and its last resort,
//! the underserving swap and its cooldown, and DEC-2741 (b)'s two exemptions, with the dial and
//! flow tasks running.

use dash_p2p::OpenError;

use super::dial::{admitted, answer, connects, dialling, gone, known, v1, Cue, Double};
use super::flow::measured;
use super::send::{cfheaders, get_cfheaders, subscription};
use super::send::{internal, send_to};
use super::*;
use crate::network::limiter::FLOW_TICK;
use crate::network::limits::{
    request_timeout, CONNECT_DEADLINE, FILL_TICK, HANDSHAKE_TIMEOUT, SWAP_BACK_AFTER,
    SWAP_COOLDOWN, WRITE_TIMEOUT,
};
use std::net::{IpAddr, Ipv4Addr};

use dashcore::network::message_qrinfo::GetQRInfo;

const PINNED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 19999);
const PINNED2: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 19999);
const PINNED3: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 6, 7, 8)), 19999);

/// Answers the router's first ping on `at`'s connection `secs` seconds of node time later, so
/// its first pong's round trip is that, at least 1 ms, and waits until the router has it.
async fn pong(r: &SpvRouter, d: &Double, clock: &Shifted, at: SocketAddr, secs: i64) {
    let (peer, sock) = d.fars.lock()[&at].clone();
    let mut far = Far::new(r, sock);
    until(|| far.count("ping") > 0).await;
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(secs, Ordering::Relaxed);
    far.send("pong", &nonce);
    until(|| r.shared.conns.lock().get(&peer.id()).is_none_or(|c| c.ping_ms.is_some())).await;
}

/// Gives `peer`'s limiter about `rate` bytes/s of measured service, as after a bulk download,
/// once the flow task lists it, and waits until the router has it. Idle, it keeps that rate.
async fn measure(r: &SpvRouter, peer: &PeerHandle, rate: u64) {
    until(|| r.shared.flow.lock().peers.contains_key(&peer.id())).await;
    let flow = measured(rate);
    let serving = flow.serving_rate();
    r.shared.flow.lock().peers.get_mut(&peer.id()).expect("listed").flow = flow;
    until(|| r.shared.conns.lock().get(&peer.id()).is_some_and(|c| c.serving == serving)).await;
}

/// Whether `at` has a back-off entry of either kind or is discouraged.
fn penalised(r: &SpvRouter, at: SocketAddr) -> bool {
    r.shared.backoff.lock().contains_key(&at)
        || r.shared.dial_backoff.lock().contains_key(&at)
        || r.core.banlist().is_discouraged(&NetAddr::from_ip(at.ip()))
}

type Pair = (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 2], [SocketAddr; 2]);

/// A started router dialling `config`'s first two configured peers, the others refused until a
/// test cues them, or two it puts in AddrMan, with `max_peers` 2 and both admitted, and their
/// addresses. AddrMan's own key decides which addresses it takes, so tests use the ones returned.
async fn pair_with(mut config: ClientConfig) -> Pair {
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    for at in config.peers.iter().skip(2) {
        d.cue(*at, Cue::Refuse(OpenError::AlreadyConnected));
    }
    let at = match &config.peers[..] {
        [] => known(&r, 2),
        peers => peers[..2].to_vec(),
    };
    let at: [SocketAddr; 2] = at.try_into().expect("two peers");
    r.start().await;
    let a = admitted(&r, &d, at[0]).await;
    let b = admitted(&r, &d, at[1]).await;
    (r, d, clock, [a, b], at)
}

async fn pair() -> Pair {
    pair_with(v1()).await
}

/// [`pair`], both kept by the bad-lag rule with 1 ms first pongs.
async fn full_pair() -> Pair {
    full_pair_with(v1()).await
}

/// [`pair_with`], both kept by the bad-lag rule with 1 ms first pongs.
async fn full_pair_with(config: ClientConfig) -> Pair {
    let (r, d, clock, peers, at) = pair_with(config).await;
    for at in at {
        pong(&r, &d, &clock, at, 0).await;
    }
    (r, d, clock, peers, at)
}

fn swapped_at(r: &SpvRouter) -> Option<std::time::Instant> {
    r.shared.supervisor.lock().last_swap
}

/// The position of `event` among those sent.
fn sent_at(r: &SpvRouter, event: &NetworkEvent) -> Option<usize> {
    r.shared.sent.lock().iter().position(|(sent, _)| sent == event)
}

async fn stopped(r: &SpvRouter) {
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
}

/// D11, Q4, R-f: a peer whose first pong takes at least three times the best and 1 s is closed
/// at that pong, well inside its 5 s, its address last in the next round, after the untried ones
/// (discovery.rs `get`); as the only admitted peer left, the last resort, it is kept.
#[tokio::test(start_paused = true)]
async fn bad_lag_peer_closed_at_its_first_pong_unless_last_resort() {
    let (r, d, clock, [_a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    let others = known(&r, 2);
    let admitted_at =
        r.shared.conns.lock()[&b.id()].judge_at.expect("admitted") - HANDSHAKE_TIMEOUT;
    pong(&r, &d, &clock, at_b, 2).await;
    let ponged = tokio::time::Instant::now();
    until(|| b.disconnect_requested()).await;
    let closed = tokio::time::Instant::now();
    assert!(
        closed - ponged < Duration::from_secs(1),
        "closed {:?} after its pong",
        closed - ponged
    );
    assert!(closed.into_std() < admitted_at + HANDSHAKE_TIMEOUT, "closed at its deadline");
    until(|| d.opened().len() == 2 + 1 + others.len()).await;
    assert_eq!(d.opened().last(), Some(&at_b), "the turned-away peer went before an untried one");
    stopped(&r).await;

    let (r, d, clock, [a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    d.cue(at_a, Cue::Refuse(OpenError::AlreadyConnected));
    finalized(&r, &a).await;
    pong(&r, &d, &clock, at_b, 2).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!b.disconnect_requested(), "the last resort was closed");
    assert_eq!(r.connected_peers(), [at_b]);
    stopped(&r).await;
}

/// D11, Q4: a peer with no pong 5 s after its admission has lag 0, which is bad: it is closed
/// then unless it is the last resort, which is kept.
#[tokio::test(start_paused = true)]
async fn no_pong_within_five_seconds_counts_as_bad_lag() {
    let (r, d, clock, [_a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("admitted");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) - Duration::from_millis(500))
        .await;
    assert!(!b.disconnect_requested(), "closed before its 5 s");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(b.disconnect_requested(), "silent past its 5 s and kept");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "a bad-lag close penalised it");
    stopped(&r).await;

    let mut config = v1();
    config.max_peers = 1;
    let (r, d, _clock) = dialling(&config);
    let at = known(&r, 1)[0];
    r.start().await;
    let only = admitted(&r, &d, at).await;
    tokio::time::sleep(HANDSHAKE_TIMEOUT * 2).await;
    assert!(!only.disconnect_requested(), "the silent last resort was closed");
    stopped(&r).await;
}

/// R-f, R-h: a bad-lag close gives the address no back-off of either kind and no
/// discouragement, as legacy's stash gives no `Ban`, whether it came from AddrMan or is a
/// configured peer, whose failing streak it leaves alone (DEC-2760: nothing was asked).
#[tokio::test(start_paused = true)]
async fn a_supervisor_close_leaves_no_back_off() {
    let mut config = v1();
    config.peers = vec![PINNED, PINNED2];
    for config in [v1(), config] {
        let (r, d, clock, [_a, b], [first, second]) = pair_with(config).await;
        pong(&r, &d, &clock, first, 0).await;
        d.cue(second, Cue::Refuse(OpenError::AlreadyConnected));
        pong(&r, &d, &clock, second, 2).await;
        gone(&r, &b).await;
        assert!(!penalised(&r, second), "{second}: penalised");
        assert_eq!(r.shared.pinned.lock().get(&second).copied().unwrap_or(0), 0, "{second}");
        let failing = r
            .shared
            .sent
            .lock()
            .iter()
            .any(|(event, _)| matches!(event, NetworkEvent::PinnedPeerFailing { .. }));
        assert!(!failing, "{second}: reported failing");
        stopped(&r).await;
    }
}

/// R-h, DEC-2741 (a): with the set full, one connection measured below a quarter of the best is
/// named and a replacement dialled. The slow one stays while the replacement is admitted, the
/// set one past `max_peers`, and is closed with no back-off once the replacement's first pong
/// judges it good, as legacy swaps only for a replacement whose ping passed (manager.rs
/// `repair_round`). A configured peer swapped out keeps no back-off and no failing streak.
#[tokio::test(start_paused = true)]
async fn underserving_peer_swapped_after_its_replacement_is_judged_good() {
    let mut pinned = v1();
    pinned.peers = vec![PINNED, PINNED2, PINNED3];
    for config in [v1(), pinned] {
        let (r, d, clock, [a, b], [at_a, at_b]) = full_pair_with(config.clone()).await;
        let c = config.peers.get(2).copied().unwrap_or_else(|| known(&r, 1)[0]);
        d.cue(c, Cue::Attach);
        let opens = d.opens_of(c);
        measure(&r, &a, 1_000_000).await;
        measure(&r, &b, 100_000).await;
        until(|| d.opens_of(c) == opens + 1).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!b.disconnect_requested(), "swapped out before its replacement was admitted");
        admitted(&r, &d, c).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!b.disconnect_requested(), "swapped out before its replacement was judged");
        assert_eq!(r.connected_count(), 3, "the pending pair is not both kept");
        assert_eq!(swapped_at(&r), None);
        pong(&r, &d, &clock, c, 0).await;
        until(|| b.disconnect_requested()).await;
        assert!(swapped_at(&r).is_some());
        gone(&r, &b).await;
        let joined = sent_at(&r, &NetworkEvent::PeerConnected(c)).expect("announced");
        let left = sent_at(&r, &NetworkEvent::PeerDisconnected(at_b)).expect("announced");
        assert!(joined < left, "the swap left before its replacement joined");
        let mut peers = r.connected_peers();
        peers.sort();
        let mut want = [at_a, c];
        want.sort();
        assert_eq!(peers, want);
        assert!(!penalised(&r, at_b), "{at_b}: a swap penalised it");
        assert_eq!(r.shared.pinned.lock().get(&at_b).copied().unwrap_or(0), 0, "{at_b}");
        let failing = (r.shared.sent.lock().iter())
            .any(|(event, _)| matches!(event, NetworkEvent::PinnedPeerFailing { .. }));
        assert!(!failing, "{at_b}: reported failing");
        stopped(&r).await;
    }
}

/// R-h, DEC-2741 (a): a replacement whose first pong is bad is closed, with no back-off, and the
/// slow connection stays with no swap spent: legacy's `repair_round` swaps only for a replacement
/// whose ping passed and marks the cooldown only at that swap (manager.rs:1323). Its close leaves
/// the set full, so, as legacy's, nothing dials until the next wake, here the slow connection
/// named underserving again, which tries again at once, the probed replacement first (neon r2).
#[tokio::test(start_paused = true)]
async fn a_bad_lag_replacement_keeps_the_slow_peer() {
    let (r, d, clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let replacement = admitted(&r, &d, c).await;
    pong(&r, &d, &clock, c, 2).await;
    until(|| replacement.disconnect_requested()).await;
    let judged = tokio::time::Instant::now();
    gone(&r, &replacement).await;
    tokio::time::sleep(FILL_TICK * 5).await;
    assert_eq!(d.opens_of(c), 1, "closing the replacement of a full set dialled again");
    assert!(!b.disconnect_requested(), "swapped out for a bad replacement");
    assert_eq!(swapped_at(&r), None, "a failed swap spent the cooldown");
    assert!(!penalised(&r, c), "the bad replacement was penalised");
    measure(&r, &b, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    until(|| d.opens_of(c) == 2).await;
    assert!(judged.elapsed() < SWAP_COOLDOWN, "the next swap waited for a cooldown");
    stopped(&r).await;
}

/// R-h: a second swap waits for [`SWAP_COOLDOWN`] after the first, however soon another
/// connection underserves, as legacy's `repair_round`.
#[tokio::test(start_paused = true)]
async fn a_second_swap_waits_for_the_cooldown() {
    let (r, d, clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let replacement = admitted(&r, &d, c).await;
    pong(&r, &d, &clock, c, 0).await;
    gone(&r, &b).await;
    let first = tokio::time::Instant::from_std(swapped_at(&r).expect("swapped"));
    let next = known(&r, 1)[0];
    measure(&r, &replacement, 100_000).await;
    tokio::time::sleep_until(first + SWAP_COOLDOWN - Duration::from_secs(1)).await;
    assert_eq!(d.opens_of(next), 0, "swapped again within the cooldown");
    tokio::time::sleep_until(first + SWAP_COOLDOWN).await;
    measure(&r, &replacement, 1_000_000).await;
    measure(&r, &replacement, 100_000).await;
    until(|| d.opens_of(next) == 1).await;
    admitted(&r, &d, next).await;
    pong(&r, &d, &clock, next, 0).await;
    until(|| replacement.disconnect_requested()).await;
    stopped(&r).await;
}

/// DEC-2741 (b) (2), D10, router twin of `waiting_peer_is_not_swapped_out` (manager.rs:2160):
/// a read-blocked connection is neither named underserving nor ranked against the others, so
/// nothing is swapped out however long it stays blocked, and once unblocked it can be.
#[tokio::test(start_paused = true)]
async fn read_blocked_peer_is_not_swapped() {
    let (r, d, clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    let id = report(&r, &b).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    measure(&r, &a, 100_000).await;
    measure(&r, &b, 1_000_000).await;
    assert_eq!(r.shared.underserving(), None, "a read-blocked connection was ranked");
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    assert_eq!(r.shared.underserving(), None, "named while read-blocked");
    for _ in 0..4 {
        r.shared.lost.notify_one();
        tokio::time::sleep(SWAP_COOLDOWN / 2).await;
    }
    assert_eq!(d.opens_of(c), 0, "a replacement was dialled for a read-blocked connection");
    assert!(!b.disconnect_requested(), "swapped out while read-blocked");
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    until(|| d.opens_of(c) == 1).await;
    admitted(&r, &d, c).await;
    pong(&r, &d, &clock, c, 0).await;
    until(|| b.disconnect_requested()).await;
    stopped(&r).await;
}

/// DEC-2741 (b) (2), router twin of `swap_recheck_skips_a_peer_that_started_waiting`
/// (manager.rs:2201): the connection named for a swap is checked again at the replacement's
/// admission and once more when the replacement is judged good, so one that became read-blocked
/// before either is kept, and the replacement is closed, unannounced if not yet admitted.
#[tokio::test(start_paused = true)]
async fn swap_recheck_skips_a_peer_that_started_blocking() {
    for judged in [false, true] {
        let (r, d, clock, [a, b], [at_a, at_b]) = full_pair().await;
        let c = known(&r, 1)[0];
        measure(&r, &a, 1_000_000).await;
        measure(&r, &b, 100_000).await;
        until(|| d.fars.lock().contains_key(&c)).await;
        assert_eq!(r.shared.supervisor.lock().swap, Some(b.id()), "not named");
        let block = || {
            r.shared.ledger.block(report(&r, &b).id(), BlockReason::Park, r.core.clock().steady())
        };
        if judged {
            admitted(&r, &d, c).await;
            block();
            pong(&r, &d, &clock, c, 0).await;
        } else {
            block();
            let far = Far::new(&r, d.fars.lock()[&c].1.clone());
            far.send("version", &version_payload(&r, 1));
            far.send("verack", &[]);
        }
        let replacement = d.fars.lock()[&c].0.clone();
        until(|| replacement.disconnect_requested() || b.disconnect_requested()).await;
        assert!(!b.disconnect_requested(), "swapped out after it started blocking ({judged})");
        assert_eq!(swapped_at(&r), None);
        let announced = sent_at(&r, &NetworkEvent::PeerConnected(c)).is_some();
        assert_eq!(announced, judged, "admitted after the slow one started blocking");
        gone(&r, &replacement).await;
        let mut peers = r.connected_peers();
        peers.sort();
        assert_eq!(peers, [at_a, at_b]);
        stopped(&r).await;
    }
}

/// DEC-2741 (b) (1), DEC-2276 (1), with the flow and supervisor tasks running: a connection
/// read-blocked with a request in flight is not kicked by the request timeout however long the
/// block lasts, nor closed by the supervisor; once unblocked, its silence counts again.
#[tokio::test(start_paused = true)]
async fn read_blocked_peer_is_not_kicked_for_a_request_timeout() {
    let (r, d, _clock, [a, b], [at_a, at_b]) = full_pair().await;
    let far = |at| Far::new(&r, d.fars.lock()[&at].1.clone());
    let (mut fa, mut fb) = (far(at_a), far(at_b));
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| fa.count("getcfheaders") + fb.count("getcfheaders") == 1).await;
    let (peer, at) = if fa.count("getcfheaders") == 1 {
        (&a, at_a)
    } else {
        (&b, at_b)
    };
    let id = report(&r, peer).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    tokio::time::sleep(TIMEOUT * 6).await;
    assert!(!peer.disconnect_requested(), "kicked while read-blocked");
    assert!(r.connected_peers().contains(&at));
    assert!(!penalised(&r, at));
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    tokio::time::sleep(TIMEOUT + Duration::from_secs(2)).await;
    assert!(peer.disconnect_requested(), "silent after the block and kept");
    stopped(&r).await;
}

/// A new session's supervisor starts with no best lag and no swap cooldown, as legacy builds one
/// per session, and keeps the probed peers, as legacy's discoverer does.
#[tokio::test(start_paused = true)]
async fn a_new_session_resets_the_best_lag_and_cooldown_but_keeps_probed_peers() {
    let (r, _d, _clock) = dialling(&v1());
    let probed = SocketAddr::from(([3, 7, 0, 1], 19899));
    {
        let mut sup = r.shared.supervisor.lock();
        (sup.bests, sup.last_swap) = (vec![((0, 0), 1)], Some(r.core.clock().steady()));
        sup.probed.insert(probed, 5);
    }
    r.start().await;
    {
        let sup = r.shared.supervisor.lock();
        assert_eq!((sup.bests.len(), sup.last_swap), (0, None));
        assert_eq!(sup.probed.get(&probed), Some(&5));
    }
    stopped(&r).await;
}

/// M-1, DEC-2276 (1): a connection's first pong that arrives while its reader is read-blocked
/// waits unread without costing it the pong window, however long the block lasts and with
/// another judged connection open, as legacy measures the ping before its reader exists; once
/// unblocked, it is judged on the pong's real lag.
#[tokio::test(start_paused = true)]
async fn a_read_blocked_peer_keeps_its_pong_window() {
    let (r, d, clock, [_a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    until(|| far.count("ping") > 0).await;
    let id = report(&r, &b).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    tokio::time::sleep(HANDSHAKE_TIMEOUT * 3).await;
    assert!(!b.disconnect_requested(), "closed for bad lag while read-blocked");
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    until(|| r.shared.conns.lock()[&b.id()].ping_ms.is_some()).await;
    assert!(r.shared.conns.lock()[&b.id()].ping_ms < Some(1000), "the block counted as lag");
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(!b.disconnect_requested(), "closed for its real lag");
    stopped(&r).await;
}

/// m-1, Opus r3 n-2: the last resort counts only judged connections, so a bad connection judged
/// while another of its round still waits for its first pong waits too; at the silent one's
/// deadline the worse of the two, the silent one, is closed and the judged one kept.
#[tokio::test(start_paused = true)]
async fn a_bad_peer_is_not_closed_for_one_still_unjudged() {
    let (r, d, clock, [a, b], [at_a, _]) = pair().await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    pong(&r, &d, &clock, at_a, 2).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!a.disconnect_requested(), "closed for a connection still unjudged");
    until(|| b.disconnect_requested()).await;
    assert!(!a.disconnect_requested(), "the judged one was closed for the silent one");
    stopped(&r).await;
}

/// DEC-2773 Q2 (ii): a first pong read after its connection's reader was read-blocked may have
/// waited in dash-p2p's paused socket, so its lag includes our own pause. However far over the
/// bad-lag line, it is never judged bad, the connection is kept as judged, and the sample neither
/// lowers nor raises the best lag. Legacy, which pings before its reader exists, never sees one.
#[tokio::test(start_paused = true)]
async fn a_pong_read_across_a_reader_block_is_never_judged_bad() {
    for best in [None, Some(5000)] {
        let (r, d, clock, [a, b], [at_a, at_b]) = pair().await;
        pong(&r, &d, &clock, at_a, 0).await;
        until(|| r.shared.conns.lock()[&a.id()].judge_at.is_none()).await;
        if best.is_some() {
            r.shared.supervisor.lock().bests =
                best.into_iter().map(|ms| ((0, i64::MIN), ms)).collect();
        }
        let kept = r.shared.supervisor.lock().bests.clone();
        let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
        until(|| far.count("ping") > 0).await;
        let id = report(&r, &b).id();
        r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
        tokio::time::sleep(FLOW_TICK * 2).await;
        let nonce = far.last("ping").expect("our ping");
        clock.node.fetch_add(2, Ordering::Relaxed);
        far.send("pong", &nonce);
        r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
        until(|| r.shared.conns.lock()[&b.id()].ping_ms.is_some()).await;
        assert!(r.shared.conns.lock()[&b.id()].ping_ms >= Some(2000), "not over the line");
        tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
        assert!(!b.disconnect_requested(), "closed for a pong read across a block");
        assert_eq!(r.shared.conns.lock()[&b.id()].judge_at, None, "not kept as judged");
        assert_eq!(r.shared.supervisor.lock().bests, kept, "the late sample moved the best");
        stopped(&r).await;
    }
}

/// Neon r2 M-1: a `Budget` read-block that starts and ends before a connection's admission
/// spares none of its first pong: with no block since its admission, a bad one read after the
/// flow task's first pass over the connection closes it while another judged one is open.
#[tokio::test(start_paused = true)]
async fn a_block_before_admission_does_not_spare_a_bad_peer() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_a, at_b]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    admitted(&r, &d, at_a).await;
    pong(&r, &d, &clock, at_a, 0).await;
    until(|| d.fars.lock().contains_key(&at_b)).await;
    let b = d.fars.lock()[&at_b].0.clone();
    until(|| r.shared.conns.lock().contains_key(&b.id())).await;
    let id = r.shared.conns.lock()[&b.id()].id;
    let _invs = subscribed(&r, &[MessageType::Inv], SubCap::for_kind(MessageType::Inv));
    let room = InboundMessage::new(inv(1)).retained_bytes().expect("hub-eligible");
    let mut locks = subscribed(&r, &[MessageType::ChainLock], SubCap::from(NonZeroUsize::MIN));
    let filler = Arc::new(InboundMessage::new(inv(100)));
    let mock = PeerRef::mock(SocketAddr::from(([9, 9, 9, 9], 1)), 999);
    let offer = r.shared.hub.offer(mock, MessageType::ChainLock, filler, HUB_BYTES - room, None);
    assert_eq!(offer.ok(), Some(Offer::Delivered));
    Far::new(&r, d.fars.lock()[&at_a].1.clone()).msg(inv(1));
    until(|| r.shared.ledger.is_blocked(id)).await;
    ready(&mut locks).expect("the filler");
    until(|| !r.shared.ledger.is_blocked(id)).await;
    assert!(r.shared.conns.lock()[&b.id()].blocks > 0, "no block before its admission");
    admitted(&r, &d, at_b).await;
    until(|| r.shared.flow.lock().peers.contains_key(&b.id())).await;
    pong(&r, &d, &clock, at_b, 2).await;
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(b.disconnect_requested(), "a block before its admission spared its bad lag");
    stopped(&r).await;
}

/// Neon r2 m-1: a connection read-blocked when its pong deadline passes, before the flow task
/// moves the deadline, is not timed out while blocked.
#[tokio::test(start_paused = true)]
async fn a_read_blocked_peer_is_not_timed_out_at_its_deadline() {
    let (r, d, clock, [_a, b], [at_a, _]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    let (id, now) = (report(&r, &b).id(), r.core.clock().steady());
    r.shared.ledger.block(id, BlockReason::Park, now);
    r.shared.conns.lock().get_mut(&b.id()).expect("admitted").judge_at = Some(now);
    r.shared.judge(&r.core);
    assert!(!b.disconnect_requested(), "timed out while read-blocked");
    stopped(&r).await;
}

/// A full pair whose second connection underserves, and the replacement admitted to swap it out,
/// whose first pong, `secs` late by its socket-read time, is read after a reader block that
/// covered two flow passes, so it is spared (DEC-2773 Q2 (ii)); and that replacement's address.
async fn spared_replacement(secs: i64) -> (SpvRouter, PeerHandle, PeerHandle, SocketAddr) {
    let (r, d, clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let replacement = admitted(&r, &d, c).await;
    let mut far = Far::new(&r, d.fars.lock()[&c].1.clone());
    until(|| far.count("ping") > 0).await;
    let id = report(&r, &replacement).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(r.shared.conns.lock()[&replacement.id()].ping_blocked, "not spared");
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(secs, Ordering::Relaxed);
    far.send("pong", &nonce);
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    until(|| replacement.disconnect_requested() || b.disconnect_requested()).await;
    (r, b, replacement, c)
}

/// DEC-2779 (1), Opus r3 M-1: a spared replacement is never judged bad, but its socket-time sample
/// still decides the swap, as legacy swaps only for a replacement whose ping passed: over the
/// bad-lag line the swap is refused, the replacement closed with no back-off, the slow connection
/// kept and no cooldown spent.
#[tokio::test(start_paused = true)]
async fn a_spared_replacement_over_the_line_refuses_the_swap() {
    let (r, b, replacement, c) = spared_replacement(2).await;
    assert!(!b.disconnect_requested(), "swapped out for a spared replacement over the line");
    assert!(replacement.disconnect_requested(), "the replacement was kept");
    assert_eq!(swapped_at(&r), None, "a refused swap spent the cooldown");
    assert!(!penalised(&r, c), "the refused replacement was penalised");
    stopped(&r).await;
}

/// DEC-2779 (1): the twin, a spared replacement whose sample is under the bad-lag line, completes
/// the swap.
#[tokio::test(start_paused = true)]
async fn a_spared_replacement_under_the_line_completes_the_swap() {
    let (r, b, replacement, c) = spared_replacement(0).await;
    assert!(b.disconnect_requested(), "the slow connection was kept");
    assert!(!replacement.disconnect_requested(), "a spared replacement under the line was closed");
    assert!(swapped_at(&r).is_some(), "the swap spent no cooldown");
    assert!(!penalised(&r, c), "the replacement was penalised");
    stopped(&r).await;
}

/// DEC-2779 (2), Opus r3 M-2: a connection that never answers its first ping, under short reader
/// blocks between every flow pass that keep moving its pong deadline, is timed out for its routed
/// requests before it is judged. Legacy never admits a peer whose handshake ping failed, so it is
/// closed with no kick back-off, no dial back-off and no discouragement. The judged connection
/// times out too, so the pass may kick it first; it still counts as open for the silent one, whose
/// round accepted it (BL-1178 R4-c, DEC-2787).
#[tokio::test(start_paused = true)]
async fn a_silent_peer_timed_out_before_its_pong_is_judged_is_not_penalised() {
    let (r, d, clock, [_a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| far.count("getcfheaders") > 0).await;
    tokio::time::sleep(FLOW_TICK / 2).await;
    let start = tokio::time::Instant::now();
    for _ in 0..120 {
        if let Some(c) = r.shared.conns.lock().get_mut(&b.id()) {
            c.blocks += 1;
        }
        tokio::time::sleep(FLOW_TICK).await;
        if b.disconnect_requested() {
            break;
        }
    }
    assert!(b.disconnect_requested(), "never closed");
    assert!(start.elapsed() > HANDSHAKE_TIMEOUT * 2, "closed at its pong deadline, not timed out");
    assert!(!penalised(&r, at_b), "a peer timed out before its pong was judged was penalised");
    drop(sub);
    stopped(&r).await;
}

/// DEC-2779 (3), Opus r3 n-1: connections due in one judge pass are judged in the order their first
/// pongs were read, each against the best lag as it stood then, as legacy's completion order: an
/// earlier 1100 ms pong is judged against itself and kept, though a later 300 ms one read in the
/// same flow pass lowers the line to 1 s, with a third judged connection open.
#[tokio::test(start_paused = true)]
async fn pongs_read_in_one_pass_are_judged_in_read_order() {
    let mut config = v1();
    config.max_peers = 3;
    let (r, d, clock) = dialling(&config);
    let [at_a, at_b, at_c]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let a = admitted(&r, &d, at_a).await;
    let b = admitted(&r, &d, at_b).await;
    let c = admitted(&r, &d, at_c).await;
    pong(&r, &d, &clock, at_a, 9).await;
    until(|| r.shared.conns.lock()[&a.id()].judge_at.is_none()).await;
    for (peer, ms, read) in [(&b, 1100, 1), (&c, 300, 2)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        (conn.ping_ms, conn.pong_us) = (Some(ms), read);
    }
    r.shared.judge(&r.core);
    assert!(!b.disconnect_requested(), "a later, faster pong made an earlier one bad");
    assert!(!c.disconnect_requested(), "the faster pong was closed");
    let round = r.shared.conns.lock()[&b.id()].round;
    let mut bests = r.shared.supervisor.lock().bests.clone();
    bests.sort_unstable();
    assert_eq!(bests, [((round, 1), 1100), ((round, 2), 300)]);
    stopped(&r).await;
}

/// Opus r4 n-3: a first pong is rated against the best of the pongs read up to it, whichever
/// judge pass takes it, as legacy's completion order: an 1100 ms pong read before a 300 ms one but
/// judged a pass after it is judged against itself and kept, with a third judged connection open.
#[tokio::test(start_paused = true)]
async fn a_pong_read_first_but_judged_a_pass_later_is_rated_by_its_read_time() {
    let mut config = v1();
    config.max_peers = 3;
    let (r, d, clock) = dialling(&config);
    let [at_a, at_b, at_c]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let a = admitted(&r, &d, at_a).await;
    let b = admitted(&r, &d, at_b).await;
    let c = admitted(&r, &d, at_c).await;
    pong(&r, &d, &clock, at_a, 9).await;
    until(|| r.shared.conns.lock()[&a.id()].judge_at.is_none()).await;
    for (peer, ms, read) in [(&c, 300, 2), (&b, 1100, 1)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        (conn.ping_ms, conn.pong_us) = (Some(ms), read);
        drop(conns);
        r.shared.judge(&r.core);
    }
    assert!(!b.disconnect_requested(), "a pong read earlier was rated against one read later");
    assert!(!c.disconnect_requested(), "the faster pong was closed");
    stopped(&r).await;
}

/// Opus r4 n-2: a connection's first pong stores the node time its socket read it, which the
/// judge rates it by (DEC-2779 (3)).
#[tokio::test(start_paused = true)]
async fn a_first_pong_stores_its_read_time() {
    let (r, d, clock, [a, b], [at_a, at_b]) = pair().await;
    let mut read = Vec::new();
    for (peer, at, secs) in [(&a, at_a, 3), (&b, at_b, 1)] {
        pong(&r, &d, &clock, at, secs).await;
        let stored = r.shared.conns.lock()[&peer.id()].pong_us;
        let now = r.core.clock().node_now_micros();
        assert_eq!(stored, now, "the first pong's read time was not stored");
        read.push(stored);
    }
    assert!(read[0] < read[1], "the read times are out of order");
    stopped(&r).await;
}

/// Opus r4 m-1: a connection that never answers its first ping, timed out for its routed requests
/// before it is judged while no other connection is open, is legacy's last resort, which legacy
/// admits and its monitor then kicks, so it is kicked with the ten-minute back-off.
#[tokio::test(start_paused = true)]
async fn a_silent_last_resort_timed_out_is_kicked_with_the_back_off() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, _clock) = dialling(&config);
    let at = known(&r, 1)[0];
    r.start().await;
    let only = admitted(&r, &d, at).await;
    let mut far = Far::new(&r, d.fars.lock()[&at].1.clone());
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| far.count("getcfheaders") > 0).await;
    tokio::time::sleep(FLOW_TICK / 2).await;
    for _ in 0..120 {
        if let Some(c) = r.shared.conns.lock().get_mut(&only.id()) {
            c.blocks += 1;
        }
        tokio::time::sleep(FLOW_TICK).await;
        if only.disconnect_requested() {
            break;
        }
    }
    assert!(only.disconnect_requested(), "never closed");
    assert!(r.shared.conns.lock()[&only.id()].timed_out, "closed at its pong deadline");
    assert!(r.shared.backoff.lock().contains_key(&at), "the last resort lost its kick back-off");
    drop(sub);
    stopped(&r).await;
}

/// Item 1 (b), DEC-2802: a swap round's arrivals after its admitted replacement wait as reserves,
/// unannounced, and passing ones wait while the replacement is undecided. Once it is closed for
/// bad lag, the first passing reserve swaps the slow connection out, announced before it leaves,
/// and a later passing one is closed as full and probed, as legacy's round offers each passing
/// completion to `admit` in turn. The reserves answer first, as a node-time pong delay is
/// counted by every ping still unanswered.
#[tokio::test(start_paused = true)]
async fn a_swap_round_swaps_for_its_first_passing_reserve() {
    let (r, d, clock, [a, b], [_, at_b]) = full_pair().await;
    let [c1, c2, c3]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let first = admitted(&r, &d, c1).await;
    let second = answer(&r, &d, c2, full()).await;
    tokio::time::sleep(FLOW_TICK).await;
    let reserves = [second, answer(&r, &d, c3, full()).await];
    tokio::time::sleep(FLOW_TICK * 2).await;
    for (peer, at) in reserves.iter().zip([c2, c3]) {
        assert!(!peer.disconnect_requested(), "{at}: closed as full while its round was undecided");
        assert!(!r.connected_peers().contains(&at), "{at}: announced as a reserve");
    }
    pong(&r, &d, &clock, c2, 0).await;
    pong(&r, &d, &clock, c3, 0).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!b.disconnect_requested(), "swapped while the round's replacement was undecided");
    assert!(!r.connected_peers().contains(&c2), "joined while the replacement was undecided");
    pong(&r, &d, &clock, c1, 2).await;
    assert!(within(|| first.disconnect_requested()).await, "the bad replacement was kept");
    assert!(within(|| b.disconnect_requested()).await, "the round's passing reserve did not swap");
    assert!(swapped_at(&r).is_some(), "the swap spent no cooldown");
    gone(&r, &b).await;
    let joined = sent_at(&r, &NetworkEvent::PeerConnected(c2)).expect("announced");
    let left = sent_at(&r, &NetworkEvent::PeerDisconnected(at_b)).expect("announced");
    assert!(joined < left, "the swap left before its reserve joined");
    let closed = within(|| reserves[1].disconnect_requested()).await;
    assert!(closed, "a second passing reserve was kept");
    assert!(r.shared.supervisor.lock().probed.contains_key(&c3), "its full close was not probed");
    assert!(!r.connected_peers().contains(&c3), "{c3}: announced");
    for at in [c1, c2, c3, at_b] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// N-1, DEC-2802: a short round's arrival past `max_peers` waits as a reserve. Once the admitted
/// one's first pong is bad and the reserve's passes, the bad one is closed and the reserve joins,
/// announced, as legacy joins a later passing completion and stashes the bad one.
#[tokio::test(start_paused = true)]
async fn a_short_round_joins_a_passing_reserve_when_its_admitted_one_fails() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c, _]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    let c = answer(&r, &d, at_c, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!c.disconnect_requested(), "the round's passing arrival was closed as full");
    pong(&r, &d, &clock, at_c, 0).await;
    pong(&r, &d, &clock, at_b, 2).await;
    let closed = within(|| b.disconnect_requested()).await;
    assert!(closed, "kept a bad peer its round's passing arrival replaced");
    let joined = within(|| r.connected_peers().contains(&at_c)).await;
    assert!(joined, "the passing reserve did not join");
    gone(&r, &b).await;
    assert!(!c.disconnect_requested(), "the passing reserve was closed");
    assert_eq!(r.connected_peers(), [at_c]);
    for at in [at_b, at_c] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// M1 (DEC-2829): a round's bad connections are judged worst first, reserves among them, so of a
/// bad admitted one and its round's worse bad reserve, judged in one pass, the reserve is closed
/// and probed and the admitted one kept as the last resort, as legacy keeps the least bad.
#[tokio::test(start_paused = true)]
async fn of_a_bad_peer_and_its_worse_bad_reserve_the_less_bad_is_kept() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    let c = answer(&r, &d, at_c, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!c.disconnect_requested(), "the round's arrival past max_peers was closed as full");
    pong(&r, &d, &clock, at_b, 1).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!b.disconnect_requested(), "closed while its round's reserve was unjudged");
    pong(&r, &d, &clock, at_c, 1).await;
    let closed = within(|| c.disconnect_requested()).await;
    assert!(closed, "the worse reserve was kept");
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!b.disconnect_requested(), "the less bad one was closed");
    assert_eq!(r.connected_peers(), [at_b]);
    let probed = r.shared.supervisor.lock().probed.get(&at_c).copied();
    assert!(probed.is_some_and(|lag| lag >= 2000), "the reserve was not probed: {probed:?}");
    for at in [at_b, at_c] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// M4 (DEC-2829): a bad reserve its round would keep as the last resort is promoted only into a
/// short set. A later round's admission filling the set (its round moved, as no round dials while
/// the reserve is undecided) leaves it closed as full and probed, so `max_peers` is never passed.
#[tokio::test(start_paused = true)]
async fn a_last_resort_reserve_is_closed_as_full_when_a_later_round_filled_the_set() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    let c = answer(&r, &d, at_c, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!c.disconnect_requested(), "the round's arrival past max_peers was closed as full");
    r.shared.conns.lock().get_mut(&b.id()).expect("admitted").round += 1;
    pong(&r, &d, &clock, at_c, 2).await;
    let closed = within(|| c.disconnect_requested()).await;
    assert!(closed, "a last resort reserve was promoted into a full set");
    assert_eq!(r.connected_peers(), [at_b]);
    assert_eq!(connects(&r), 1, "the reserve was announced");
    assert!(r.shared.supervisor.lock().probed.contains_key(&at_c), "its close was not probed");
    assert!(!penalised(&r, at_c), "its close penalised it");
    stopped(&r).await;
}

/// A connection of one fill round with a best of 10 ms preset, waiting on its round's `N`
/// reserves with a 1 s first pong, then timed out for an untracked request while the reserves'
/// deadlines keep moving; each reserve's own first ping is answered as the test chooses.
async fn timed_out_beside_reserves<const N: usize>(
) -> (SpvRouter, Arc<Double>, Arc<Shifted>, (PeerHandle, SocketAddr), [(PeerHandle, SocketAddr); N])
{
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let ats = known(&r, N + 1);
    r.start().await;
    let w = admitted(&r, &d, ats[0]).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    let mut far = Far::new(&r, d.fars.lock()[&ats[0]].1.clone());
    until(|| far.count("ping") > 0).await;
    clock.node.fetch_add(1, Ordering::Relaxed);
    let mut reserves = Vec::new();
    for &at in &ats[1..] {
        reserves.push((answer(&r, &d, at, full()).await, at));
    }
    let reserves: [_; N] = reserves.try_into().unwrap_or_else(|_| panic!("{N} reserves"));
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    until(|| r.shared.conns.lock()[&w.id()].ping_ms.is_some()).await;
    let (first, rounds): (_, Vec<_>) = {
        let conns = r.shared.conns.lock();
        let round = |p: &PeerHandle| conns.get(&p.id()).map(|c| c.round);
        (round(&w), reserves.iter().map(|(v, _)| round(v)).collect())
    };
    assert!(rounds.iter().all(Option::is_some), "the reserve was closed before its round check");
    assert!(rounds.iter().all(|at| *at == first), "dialled in two rounds");
    assert!(send_to(&r, &report(&r, &w), qrinfo()), "sent");
    let open: Vec<_> = reserves.iter().map(|(v, _)| v).collect();
    let closed = ticks(&r, &open, || w.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    for (v, at) in &reserves {
        assert!(!v.disconnect_requested(), "its round's reserve was closed");
        assert!(!r.connected_peers().contains(at), "its round's reserve was announced");
    }
    (r, d, clock, (w, ats[0]), reserves)
}

/// [`timed_out_beside_reserves`] with one reserve.
async fn timed_out_beside_a_reserve(
) -> (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 2], [SocketAddr; 2]) {
    let (r, d, clock, (w, at_w), [(v, at_v)]) = timed_out_beside_reserves().await;
    (r, d, clock, [w, v], [at_w, at_v])
}

/// Whether `at` is owed its round's settlement.
fn owed(r: &SpvRouter, at: SocketAddr) -> bool {
    r.shared.supervisor.lock().rounds.values().any(|s| s.owed.iter().any(|o| o.1 == Some(at)))
}

/// M3 (DEC-2829), the timer step and the per-pass settlement: a waiting connection timed out while
/// its round's reserve is undecided is closed with no back-off and owed, as legacy never times out
/// a completion its round has not decided; it stays owed while the reserve is open, and once the
/// reserve closes with nothing kept it takes the kick back-off, as legacy's last resort kicked.
#[tokio::test(start_paused = true)]
async fn a_peer_timed_out_beside_a_waiting_reserve_is_settled_once_the_reserve_closes() {
    let (r, d, _clock, [_w, v], [at_w, at_v]) = timed_out_beside_a_reserve().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer whose round had a reserve waiting");
    assert!(owed(&r, at_w), "not owed beside its round's reserve");
    let open = [&v];
    let early = tokio::time::timeout(FLOW_TICK * 8, ticks(&r, &open, || penalised(&r, at_w)));
    let early = early.await.unwrap_or(false);
    assert!(!early, "settled while its round's reserve was open");
    assert!(owed(&r, at_w), "no longer owed while its round's reserve was open");
    d.fars.lock()[&at_v].1.close();
    gone(&r, &v).await;
    let settled = within(|| r.shared.backoff.lock().contains_key(&at_w)).await;
    assert!(settled, "not backed off once its round's reserve closed with nothing kept");
    assert!(!owed(&r, at_w), "still owed after its round was settled");
    assert!(!penalised(&r, at_v), "the reserve's close penalised it");
    stopped(&r).await;
}

/// M3 (DEC-2829), the judge's keep branch: an owed connection that outranks its round's bad
/// reserve, kept as the last resort, takes the kick back-off, and the reserve is closed for bad
/// lag, unannounced, as legacy kept and then kicked the less bad one.
#[tokio::test(start_paused = true)]
async fn a_bad_reserve_kept_as_last_resort_is_closed_for_an_owed_peer_that_outranks_it() {
    let (r, d, clock, [_w, v], [at_w, at_v]) = timed_out_beside_a_reserve().await;
    pong(&r, &d, &clock, at_v, 2).await;
    let closed = within(|| v.disconnect_requested()).await;
    assert!(closed, "kept a bad reserve an owed peer outranks");
    assert!(r.shared.backoff.lock().contains_key(&at_w), "the owed peer was not backed off");
    assert!(!penalised(&r, at_v), "the reserve's close penalised it");
    assert!(r.shared.supervisor.lock().probed.contains_key(&at_v), "its close was not probed");
    assert_eq!(connects(&r), 1, "the reserve was announced");
    stopped(&r).await;
}

/// M3 (DEC-2829), accept's clear on a promotion: an owed connection's round that promotes its
/// passing reserve never backs it off, as legacy stashes it once its round joined one.
#[tokio::test(start_paused = true)]
async fn a_promoted_reserve_clears_its_rounds_owed_peer() {
    let (r, d, clock, [_w, v], [at_w, at_v]) = timed_out_beside_a_reserve().await;
    pong(&r, &d, &clock, at_v, 0).await;
    let joined = within(|| r.connected_peers().contains(&at_v)).await;
    assert!(joined, "the passing reserve was not promoted");
    assert!(!owed(&r, at_w), "still owed after its round promoted one");
    tokio::time::sleep(FLOW_TICK * 4).await;
    assert!(!penalised(&r, at_w), "an owed peer was backed off after its round promoted one");
    assert!(!v.disconnect_requested(), "the promoted reserve was closed");
    stopped(&r).await;
}

/// M3 (DEC-2829), accept's clear on a promotion, fold 1 (minor-3): while a second reserve of the
/// round is undecided, only the promotion clears the owed connection, so it takes no back-off
/// once the promoted one leaves and the other is closed for bad lag, as legacy's round that
/// joined one stashes its other completions.
#[tokio::test(start_paused = true)]
async fn a_promotion_clears_its_rounds_owed_peer_beside_an_undecided_reserve() {
    let (r, d, clock, (_w, at_w), [(v, at_v), (u, at_u)]) = timed_out_beside_reserves().await;
    pong(&r, &d, &clock, at_v, 0).await;
    let joined = ticks(&r, &[&u], || r.connected_peers().contains(&at_v)).await;
    assert!(joined, "the passing reserve was not promoted");
    let undecided = r.shared.conns.lock()[&u.id()].judge_at.is_some();
    assert!(undecided, "its round's other reserve was judged");
    assert!(!owed(&r, at_w), "still owed after its round promoted one");
    d.fars.lock()[&at_v].1.close();
    let left = ticks(&r, &[&u], || !r.shared.conns.lock().contains_key(&v.id())).await;
    assert!(left, "the promoted one never left");
    pong(&r, &d, &clock, at_u, 2).await;
    let closed = within(|| u.disconnect_requested()).await;
    assert!(closed, "kept a bad reserve of a round that joined one");
    tokio::time::sleep(FLOW_TICK * 4).await;
    assert!(!penalised(&r, at_w), "an owed peer was backed off after its round promoted one");
    assert!(!penalised(&r, at_u), "the reserve's close penalised it");
    stopped(&r).await;
}

/// N-1 (DEC-2802), fold 1 (minor-3): of a bad admitted connection and its round's less bad
/// reserve, judged in one pass, the admitted one is closed and the reserve kept as the last
/// resort, promoted into the short set, as legacy keeps its least bad completion.
#[tokio::test(start_paused = true)]
async fn of_a_bad_peer_and_its_less_bad_reserve_the_reserve_is_kept() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    let c = answer(&r, &d, at_c, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!c.disconnect_requested(), "the round's arrival past max_peers was closed as full");
    pong(&r, &d, &clock, at_c, 1).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!c.disconnect_requested(), "a bad reserve was closed while its round was unjudged");
    pong(&r, &d, &clock, at_b, 1).await;
    assert!(within(|| b.disconnect_requested()).await, "the worse admitted one was kept");
    let joined = within(|| r.connected_peers().contains(&at_c)).await;
    assert!(joined, "the less bad reserve was not kept as the last resort");
    assert!(!c.disconnect_requested(), "the less bad reserve was closed");
    for at in [at_b, at_c] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// C8 (DEC-2760), fold 1 (M-1): a promoted reserve's first tagged response ends its configured
/// peer's failing streak, as an admitted connection's does; it was marked answered only while it
/// waited, so that its close was no failure.
#[tokio::test(start_paused = true)]
async fn a_promoted_reserves_first_response_ends_its_failing_streak() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c, _]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let _b = admitted(&r, &d, at_b).await;
    let c = answer(&r, &d, at_c, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    pong(&r, &d, &clock, at_c, 0).await;
    pong(&r, &d, &clock, at_b, 2).await;
    let joined = within(|| r.connected_peers().contains(&at_c)).await;
    assert!(joined, "the passing reserve did not join");
    r.shared.pinned.lock().insert(at_c, 3);
    r.shared.answered(&c);
    let streak = r.shared.pinned.lock().get(&at_c).copied();
    assert_eq!(streak, Some(0), "a promoted reserve's first tagged response kept its streak");
    stopped(&r).await;
}

/// Fold 1 (minor-1): two handshakes read in one pass share a deadline, and unmeasured at it,
/// their bad-lag rank ties; the reserve, the later completion, ranks worse, so the admitted one
/// is kept and the reserve closed unannounced, as legacy keeps the earliest of equal lags. The
/// `conns` map's order is random, so the shape runs 24 times.
#[tokio::test(start_paused = true)]
async fn of_two_unmeasured_handshakes_of_one_pass_the_admitted_one_is_kept() {
    for _ in 0..24 {
        let mut config = v1();
        config.max_peers = 1;
        let (r, d, _clock) = dialling(&config);
        let ats: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
        r.start().await;
        until(|| d.fars.lock().len() == 2).await;
        let fars = ats.map(|at| d.fars.lock()[&at].clone());
        for (_, sock) in &fars {
            let far = Far::new(&r, sock.clone());
            far.send("version", &version_payload(&r, 1));
            far.send("verack", &[]);
        }
        until(|| fars.iter().all(|(peer, _)| peer.successfully_connected())).await;
        let first = r.connected_peers();
        assert_eq!(first.len(), 1, "admitted past max_peers");
        let at = |peer: &PeerHandle| r.shared.conns.lock()[&peer.id()].judge_at;
        assert_eq!(at(&fars[0].0), at(&fars[1].0), "the two deadlines differ");
        until(|| fars.iter().any(|(peer, _)| peer.disconnect_requested())).await;
        tokio::time::sleep(FLOW_TICK * 8).await;
        assert_eq!(r.connected_peers(), first, "the later completion was kept");
        assert_eq!(connects(&r), 1, "the reserve was announced");
        stopped(&r).await;
    }
}

/// Calls its function with each warning this thread logs while the guards are kept. A second
/// dispatch stays live, as in `LogLines`, so tracing never takes its one-dispatcher path, where a
/// callsite first reached on another thread is cached as wanted by no one.
struct OnWarn(Box<dyn Fn(&str) + Send + Sync>);

impl OnWarn {
    fn capture(
        on: impl Fn(&str) + Send + Sync + 'static,
    ) -> (tracing::Dispatch, tracing::subscriber::DefaultGuard) {
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let guard = tracing::subscriber::set_default(Self(Box::new(on)));
        tracing::callsite::rebuild_interest_cache();
        (second, guard)
    }
}

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for OnWarn {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        (self.0)(&message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Opus r4 n-1: a culprit another task asks to disconnect while the timer pass kicks the culprit
/// before it, as the flow task's bad-lag close can on another worker, is not kicked: its close was
/// not the timeout's, so it takes no back-off, while the culprit kicked first takes one.
#[tokio::test(start_paused = true)]
async fn a_culprit_closed_during_the_timer_pass_is_not_kicked() {
    let (r, d, _clock, [a, b], [at_a, at_b]) = full_pair().await;
    let far = |at| Far::new(&r, d.fars.lock()[&at].1.clone());
    let (mut fa, mut fb) = (far(at_a), far(at_b));
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| fa.count("getcfheaders") > 0 && fb.count("getcfheaders") > 0).await;
    let (core, peers) = (r.core.clone(), [(a.clone(), at_a), (b.clone(), at_b)]);
    let closed = Arc::new(Mutex::new(None));
    let first = closed.clone();
    let _warns = OnWarn::capture(move |line| {
        let Some(kicked) = line.strip_prefix("request timeout: kicking ") else {
            return;
        };
        let mut closed = first.lock();
        if closed.is_none() {
            let (other, at) = peers.iter().find(|(_, at)| at.to_string() != kicked).expect("two");
            core.disconnect(other.id(), Why::Processor("bad lag"));
            *closed = Some((kicked.to_string(), *at));
        }
    });
    until(|| a.disconnect_requested() && b.disconnect_requested()).await;
    let (kicked, other) = closed.lock().clone().expect("a culprit was kicked");
    let kicked: SocketAddr = kicked.parse().expect("an address");
    assert!(r.shared.backoff.lock().contains_key(&kicked), "the first culprit was not kicked");
    assert!(!r.shared.backoff.lock().contains_key(&other), "a culprit already closed was kicked");
    drop(sub);
    stopped(&r).await;
}

/// Opus r3 n-3: a wake that comes while a swap is pending, here a different connection newly
/// named underserving, is kept and delivered when the pending swap ends, as legacy's supervisor
/// keeps a wake that comes during its round: once the replacement is closed for bad lag, a new
/// replacement is dialled with no further wake.
#[tokio::test(start_paused = true)]
async fn a_wake_during_a_pending_swap_is_kept_for_when_it_fails() {
    let (r, d, clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let replacement = admitted(&r, &d, c).await;
    let next = known(&r, 1)[0];
    measure(&r, &a, 100_000).await;
    measure(&r, &b, 1_000_000).await;
    assert_eq!(r.shared.underserving(), Some(a.id()), "not named");
    let opened = d.opened().len();
    tokio::time::sleep(FILL_TICK * 2).await;
    assert_eq!(d.opened().len(), opened, "dialled while the swap was pending");
    pong(&r, &d, &clock, c, 2).await;
    until(|| replacement.disconnect_requested()).await;
    tokio::time::sleep(FILL_TICK).await;
    let dialled = d.opened().len() > opened;
    assert!(dialled, "the wake during the pending swap was lost ({next} not dialled)");
    stopped(&r).await;
}

/// Two connections of one fill round, the second admitted a second after the first, whose first
/// pings the test answers as it chooses, and their addresses.
async fn one_round() -> (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 2], [SocketAddr; 2]) {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let c = admitted(&r, &d, at_c).await;
    let round = |conns: &HashMap<_, Conn>| (conns[&b.id()].round, conns[&c.id()].round);
    let (first, second) = round(&r.shared.conns.lock());
    assert_eq!(first, second, "dialled in two rounds");
    (r, d, clock, [b, c], [at_b, at_c])
}

/// Opus r3 n-2: legacy decides the last resort after its whole round, so a bad connection judged
/// while another of its round is unjudged waits for that one: when it passes, the bad one is
/// closed with no back-off, as legacy's stash.
#[tokio::test(start_paused = true)]
async fn a_bad_peer_judged_before_its_round_is_complete_is_closed_when_another_passes() {
    let (r, d, clock, [b, c], [at_b, at_c]) = one_round().await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("admitted");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) + FLOW_TICK * 2).await;
    assert!(!b.disconnect_requested(), "closed while its round's other was unjudged");
    pong(&r, &d, &clock, at_c, 0).await;
    let closed = within(|| b.disconnect_requested()).await;
    assert!(closed, "kept a bad peer its own round replaced");
    assert!(!c.disconnect_requested(), "the passing one was closed");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// Opus r3 n-2 (2b): of two connections of one round that never answer their first pings, the
/// earlier one is kept and the later closed, as legacy keeps the earliest of equal lags.
#[tokio::test(start_paused = true)]
async fn of_two_unanswered_the_earlier_is_kept() {
    let (r, _d, _clock, [b, c], _) = one_round().await;
    until(|| b.disconnect_requested() || c.disconnect_requested()).await;
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(!b.disconnect_requested(), "the earlier unanswered one was closed");
    assert!(c.disconnect_requested(), "the later unanswered one was kept");
    stopped(&r).await;
}

/// Opus r3 n-2 (2c): a connection from a later fill round never decides an earlier round's last
/// resort, as legacy's rounds run one after another: a bad connection, its round's only one, is
/// kept though a later round's connection was judged good before it.
#[tokio::test(start_paused = true)]
async fn a_later_round_does_not_decide_an_earlier_last_resort() {
    let (r, d, clock, [b, c], [at_b, at_c]) = later_round().await;
    pong(&r, &d, &clock, at_c, 0).await;
    until(|| r.shared.conns.lock()[&c.id()].judge_at.is_none()).await;
    assert!(r.shared.conns.lock()[&b.id()].judge_at.is_some(), "judged too soon");
    pong(&r, &d, &clock, at_b, 2).await;
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(!b.disconnect_requested(), "a later round's connection closed an earlier last resort");
    stopped(&r).await;
}

/// Opus r1 M-1 (DEC-2794, DEC-2795): a first pong read after its connection's deadline passed is
/// legacy's lag 0 and is not stored, so an unanswered connection waiting on its round stays
/// unanswered when a late pong comes, its lag not raised past the request-timeout floor, and is
/// closed with no back-off once its round's other passes.
#[tokio::test(start_paused = true)]
async fn a_first_pong_after_the_deadline_leaves_a_waiting_peer_unanswered() {
    let (r, d, clock, [b, c], [at_b, at_c]) = one_round().await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("admitted");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) + FLOW_TICK * 2).await;
    assert!(r.shared.conns.lock()[&b.id()].judge_at.is_some(), "not waiting");
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    until(|| far.count("ping") > 0).await;
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(6, Ordering::Relaxed);
    far.send("pong", &nonce);
    until(|| b.last_ping_us() > 0).await;
    let lag = r.shared.conns.lock()[&b.id()].lag_ms;
    assert_eq!(request_timeout(lag), request_timeout(0), "a late pong raised the request timeout");
    tokio::time::sleep(FLOW_TICK).await;
    assert!(!b.disconnect_requested(), "closed before its round's other was judged");
    pong(&r, &d, &clock, at_c, 0).await;
    let closed = within(|| b.disconnect_requested()).await;
    assert!(closed, "a first pong after the deadline turned an unanswered one good");
    assert!(!c.disconnect_requested(), "the passing one was closed");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// Opus r1 m-1 (DEC-2794): a connection waiting on its round with a bad first pong, and an
/// unjudged one of that round, time out in one timer pass, the waiting one first. Legacy keeps the
/// waiting one as its round's last resort and kicks it, and never admits the unanswered one, so
/// exactly one is kicked.
#[tokio::test(start_paused = true)]
async fn a_waiting_ponged_peer_kicked_first_still_counts_for_its_unjudged_round_mate() {
    let (r, d, clock, [a, b], [at_a, at_b]) = pair().await;
    let at = |p: &PeerHandle| r.core.peers().iter().position(|q| q.id() == p.id());
    let ((w, at_w), (u, at_u)) = if at(&a) < at(&b) {
        ((a, at_a), (b, at_b))
    } else {
        ((b, at_b), (a, at_a))
    };
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    pong(&r, &d, &clock, at_w, 1).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(r.shared.conns.lock()[&w.id()].judge_at.is_some(), "not waiting");
    let far = |at| Far::new(&r, d.fars.lock()[&at].1.clone());
    let (mut fw, mut fu) = (far(at_w), far(at_u));
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| fw.count("getcfheaders") > 0 && fu.count("getcfheaders") > 0).await;
    for _ in 0..160 {
        if let Some(c) = r.shared.conns.lock().get_mut(&u.id()) {
            c.blocks += 1;
        }
        tokio::time::sleep(FLOW_TICK).await;
        if w.disconnect_requested() && u.disconnect_requested() {
            break;
        }
    }
    assert!(w.disconnect_requested() && u.disconnect_requested(), "not both timed out");
    let kicked = |at| r.shared.backoff.lock().contains_key(&at);
    assert!(kicked(at_w), "the waiting one, legacy's last resort, was not kicked");
    assert!(!kicked(at_u), "both were kicked");
    drop(sub);
    stopped(&r).await;
}

/// Opus r2 m-1 (R2-f, DEC-2802): a first pong read across a read-block that straddles its
/// deadline between two flow passes is stored and spared, as the judge never took the connection.
#[tokio::test(start_paused = true)]
async fn a_pong_read_across_a_block_over_its_deadline_is_kept() {
    let (r, d, clock, [a, b], [at_a, at_b]) = pair().await;
    pong(&r, &d, &clock, at_a, 0).await;
    until(|| r.shared.conns.lock()[&a.id()].judge_at.is_none()).await;
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    until(|| far.count("ping") > 0).await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("admitted");
    let (due, margin) = (tokio::time::Instant::from_std(due), Duration::from_millis(2));
    tokio::time::sleep_until(due - margin).await;
    let id = report(&r, &b).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    if let Some(c) = r.shared.conns.lock().get_mut(&b.id()) {
        (c.blocks, c.ping_blocked) = (c.blocks + 1, true);
    }
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(2, Ordering::Relaxed);
    far.send("pong", &nonce);
    tokio::time::sleep_until(due + margin).await;
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    r.shared.wake.notify_waiters();
    until(|| b.last_ping_us() > 0).await;
    let stored = r.shared.conns.lock()[&b.id()].ping_ms.is_some();
    assert!(stored, "a first pong read across a block over its deadline was dropped");
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(!b.disconnect_requested(), "a pong read across a block was judged bad");
    assert!(!penalised(&r, at_b), "penalised");
    stopped(&r).await;
}

/// Returns just after a flow pass: `probe`'s block count is raised so the pass moves its deadline.
async fn after_a_pass(r: &SpvRouter, probe: &PeerHandle) {
    let due = |r: &SpvRouter| r.shared.conns.lock()[&probe.id()].judge_at;
    let at = due(r);
    r.shared.conns.lock().get_mut(&probe.id()).expect("admitted").blocks += 1;
    while due(r) == at {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// `b`'s first pong, answered half a flow tick after a pass, with its deadline set `since` the
/// moment of that pass (negative: before it), and its connection read-blocked when the pong comes
/// if `blocked`, as the drain's park; returns whether the router stored it.
async fn pong_past_due(since: i64, blocked: bool) -> bool {
    let (r, d, clock, [a, b], [_, at_b]) = pair().await;
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    until(|| far.count("ping") > 0).await;
    after_a_pass(&r, &a).await;
    let pass = r.core.clock().steady();
    tokio::time::sleep(FLOW_TICK / 2).await;
    let ms = Duration::from_millis(since.unsigned_abs());
    let due = if since < 0 {
        pass - ms
    } else {
        pass + ms
    };
    r.shared.conns.lock().get_mut(&b.id()).expect("admitted").judge_at = Some(due);
    let id = report(&r, &b).id();
    if blocked {
        r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
        if let Some(c) = r.shared.conns.lock().get_mut(&b.id()) {
            (c.blocks, c.ping_blocked) = (c.blocks + 1, true);
        }
    }
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(1, Ordering::Relaxed);
    far.send("pong", &nonce);
    if blocked {
        tokio::time::sleep(Duration::from_millis(10)).await;
        r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
        r.shared.wake.notify_waiters();
    }
    until(|| b.last_ping_us() > 0).await;
    let stored = r.shared.conns.lock()[&b.id()].ping_ms.is_some();
    stopped(&r).await;
    stored
}

/// DEC-2861 (1): a first pong dispatched past its deadline and before the next judge pass, on a
/// connection not paused since the last pass, is not stored, so the judge takes it unanswered.
#[tokio::test(start_paused = true)]
async fn a_first_pong_past_due_before_the_next_judge_pass_is_dropped() {
    assert!(!pong_past_due(10, false).await, "a pong past its deadline was stored");
}

/// DEC-2864: a first pong read during a block that began after the last pass, past its deadline
/// but within the deadline the next pass sets, is stored.
#[tokio::test(start_paused = true)]
async fn a_first_pong_within_the_deadline_the_next_pass_sets_is_kept() {
    assert!(pong_past_due(10, true).await, "a pong within its moved deadline was dropped");
}

/// DEC-2864: a deadline that passed before the last pass, which saw no block and did not move
/// it, is not moved past a pong read during a block that began after: the state a drain block
/// starting between a pass and its judge leaves. The pong is not stored.
#[tokio::test(start_paused = true)]
async fn a_first_pong_read_in_a_block_after_its_deadline_passed_unblocked_is_dropped() {
    assert!(!pong_past_due(-10, true).await, "a block after the deadline credited a late pong");
}

/// Opus r2 n-4 (DEC-2802): a last resort the judge took as unanswered keeps its lag when a first
/// pong comes after, so a late pong does not raise its request timeout.
#[tokio::test(start_paused = true)]
async fn a_last_resort_judged_unanswered_keeps_its_lag_after_a_late_pong() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let at = known(&r, 1)[0];
    r.start().await;
    let only = admitted(&r, &d, at).await;
    let mut far = Far::new(&r, d.fars.lock()[&at].1.clone());
    until(|| far.count("ping") > 0).await;
    until(|| r.shared.conns.lock()[&only.id()].judge_at.is_none()).await;
    let lag = r.shared.conns.lock()[&only.id()].lag_ms;
    let nonce = far.last("ping").expect("our ping");
    clock.node.fetch_add(6, Ordering::Relaxed);
    far.send("pong", &nonce);
    until(|| only.last_ping_us() > 0).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!only.disconnect_requested(), "the last resort was closed");
    let after = r.shared.conns.lock()[&only.id()].lag_ms;
    assert_eq!(after, lag, "a late pong raised a last resort's lag");
    stopped(&r).await;
}

/// Opus r1 m-3 (DEC-2802): legacy decides a round's last resort once all its dials have ended, so
/// a bad connection whose round-mate is still in its handshake waits for it, and is closed with no
/// back-off when that one passes.
#[tokio::test(start_paused = true)]
async fn a_bad_peer_waits_for_a_round_mate_still_in_its_handshake() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    until(|| d.fars.lock().contains_key(&at_c)).await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("admitted");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) + FLOW_TICK * 2).await;
    assert!(!b.disconnect_requested(), "closed while its round-mate was dialling");
    let c = admitted(&r, &d, at_c).await;
    pong(&r, &d, &clock, at_c, 0).await;
    let closed = within(|| b.disconnect_requested()).await;
    assert!(closed, "kept a bad peer a round-mate still dialling replaced");
    assert!(!c.disconnect_requested(), "the passing one was closed");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// N-2 (DEC-2802): legacy keeps a last resort only for a round that accepted none, so a bad
/// connection judged after its round kept one, which its peer then closed, is closed for bad lag
/// with no back-off.
#[tokio::test(start_paused = true)]
async fn a_bad_peer_is_closed_after_its_round_kept_one_that_left() {
    let (r, d, clock, [b, c], [at_b, at_c]) = one_round().await;
    pong(&r, &d, &clock, at_c, 0).await;
    until(|| r.shared.conns.lock()[&c.id()].judge_at.is_none()).await;
    d.fars.lock()[&at_c].1.close();
    gone(&r, &c).await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("unjudged");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) + FLOW_TICK * 2).await;
    assert!(b.disconnect_requested(), "kept a bad peer after its round kept one");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// Opus r1 m-2 (R4-c', the judge's side, DEC-2802): a bad connection judged after its round's
/// kept one was kicked a pass earlier is closed for bad lag with no back-off, not kept as the last
/// resort.
#[tokio::test(start_paused = true)]
async fn a_bad_peer_is_closed_after_its_round_kept_one_that_was_kicked() {
    let (r, d, clock, [b, c], [at_b, at_c]) = one_round().await;
    pong(&r, &d, &clock, at_c, 0).await;
    until(|| r.shared.conns.lock()[&c.id()].judge_at.is_none()).await;
    r.shared.kick(&r.core, &c, at_c, "kicked");
    gone(&r, &c).await;
    let due = r.shared.conns.lock()[&b.id()].judge_at.expect("unjudged");
    tokio::time::sleep_until(tokio::time::Instant::from_std(due) + FLOW_TICK * 2).await;
    assert!(b.disconnect_requested(), "kept a bad peer its round had already replaced");
    gone(&r, &b).await;
    assert!(!penalised(&r, at_b), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// N-3' (DEC-2806): a later round's bad connection waits on an earlier round's unjudged one, as
/// legacy's later round starts only once the earlier one decided it. Once that one is its round's
/// last resort, in the set, the later bad one is closed with no back-off.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_bad_peer_waits_on_an_earlier_unjudged_one() {
    let (r, d, clock, [u, w], [_, at_w]) = later_round().await;
    pong(&r, &d, &clock, at_w, 1).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "the earlier one was judged");
    assert!(!w.disconnect_requested(), "closed before the earlier round decided its one");
    let closed = within(|| w.disconnect_requested()).await;
    assert!(closed, "kept a later round's bad peer beside an earlier round's last resort");
    assert!(!u.disconnect_requested(), "the earlier round's last resort was closed");
    gone(&r, &w).await;
    assert!(!penalised(&r, at_w), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// N-3' (DEC-2806), Opus A r1 probe P2: a later round's bad connection waiting on an earlier
/// round's unjudged one that leaves is its round's last resort, as legacy's set is empty then.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_bad_peer_is_kept_when_the_earlier_unjudged_one_leaves() {
    let (r, d, clock, [u, w], [at_u, at_w]) = later_round().await;
    pong(&r, &d, &clock, at_w, 1).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!w.disconnect_requested(), "a later round's bad peer did not wait on an earlier one");
    d.cue(at_u, Cue::Refuse(OpenError::AlreadyConnected));
    d.fars.lock()[&at_u].1.close();
    gone(&r, &u).await;
    tokio::time::sleep(FLOW_TICK * 4).await;
    assert!(!w.disconnect_requested(), "closed a last resort for an earlier one that left");
    assert_eq!(r.connected_peers(), [at_w]);
    stopped(&r).await;
}

/// N-3' (DEC-2806), Opus A r1 probe P3: a later round's bad connection waits on an earlier
/// round's unjudged one whose round kept another that then left. That one is closed at its
/// deadline as its round kept one, and the later bad one is the last resort, as legacy's.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_bad_peer_is_kept_when_the_earlier_round_stashes_its_unjudged_one() {
    let (r, d, clock, [u, a, w], [at_u, at_a, at_w]) = three().await;
    r.shared.conns.lock().get_mut(&w.id()).expect("admitted").round += 1;
    pong(&r, &d, &clock, at_a, 0).await;
    until(|| r.shared.conns.lock()[&a.id()].judge_at.is_none()).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    d.cue(at_a, Cue::Refuse(OpenError::AlreadyConnected));
    d.fars.lock()[&at_a].1.close();
    pong(&r, &d, &clock, at_w, 1).await;
    let judged = || r.shared.supervisor.lock().judged.contains(&w.id());
    assert!(ticks(&r, &[&u], judged).await, "the later round's pong was not judged");
    assert!(!w.disconnect_requested(), "a later round's bad peer did not wait on an earlier one");
    let closed = within(|| u.disconnect_requested()).await;
    assert!(closed, "an unanswered one of a round that kept another was kept");
    gone(&r, &u).await;
    tokio::time::sleep(FLOW_TICK * 4).await;
    assert!(!w.disconnect_requested(), "closed a last resort for an earlier round's stashed one");
    assert_eq!(r.connected_peers(), [at_w]);
    for at in [at_u, at_w] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// R1-d (DEC-2806): a later round's bad connection waits on an earlier round's open reserve,
/// which joins the set when it passes; the bad one is then closed, as legacy's later round
/// starts only once the reserve's round took it.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_bad_peer_waits_on_an_earlier_rounds_reserve() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_b, at_w, at_v]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let b = admitted(&r, &d, at_b).await;
    let w = admitted(&r, &d, at_w).await;
    let v = answer(&r, &d, at_v, full()).await;
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!v.disconnect_requested(), "the round's arrival past max_peers was closed as full");
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    r.shared.conns.lock().get_mut(&w.id()).expect("admitted").round += 1;
    d.cue(at_b, Cue::Refuse(OpenError::AlreadyConnected));
    d.fars.lock()[&at_b].1.close();
    assert!(ticks(&r, &[&v], || !r.shared.conns.lock().contains_key(&b.id())).await);
    pong(&r, &d, &clock, at_w, 1).await;
    let judged = || r.shared.supervisor.lock().judged.contains(&w.id());
    assert!(ticks(&r, &[&v], judged).await, "the later round's pong was not judged");
    assert!(!w.disconnect_requested(), "closed before the earlier round's reserve was judged");
    pong(&r, &d, &clock, at_v, 0).await;
    let closed = within(|| w.disconnect_requested()).await;
    assert!(closed, "kept a later round's bad peer as the last resort beside an earlier reserve");
    gone(&r, &w).await;
    assert_eq!(r.connected_peers(), [at_v]);
    assert!(!penalised(&r, at_w), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// R5-d (DEC-2806): legacy rates each completion against every one before it, so a connection
/// judged good is closed for bad lag when a pong read before it is judged a pass later and puts
/// it over the line.
#[tokio::test(start_paused = true)]
async fn a_good_peer_is_closed_when_a_pong_read_before_it_is_judged_later() {
    let (r, _d, _clock, [x, y], [_, at_y]) = one_round().await;
    for (peer, ms, read) in [(&y, 1100, 2), (&x, 10, 1)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        (conn.ping_ms, conn.pong_us) = (Some(ms), read);
        drop(conns);
        r.shared.judge(&r.core);
        assert!(!x.disconnect_requested(), "the faster pong was closed");
    }
    assert!(y.disconnect_requested(), "a pong read earlier did not re-rate one judged before it");
    gone(&r, &y).await;
    assert!(!penalised(&r, at_y), "the bad-lag close penalised it");
    stopped(&r).await;
}

/// N-4 (DEC-2806): legacy's rounds never overlap, so a later round's pong never rates an earlier
/// round's, whenever it was read: an earlier round's 1100 ms pong, read after a later round's
/// 10 ms one, is judged good.
#[tokio::test(start_paused = true)]
async fn pongs_are_rated_in_round_order() {
    let (r, _d, _clock, [y, x], _) = pair().await;
    let round = r.shared.conns.lock()[&y.id()].round;
    for (peer, ms, read, at) in [(&x, 10, 1, round + 1), (&y, 1100, 2, round)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        (conn.ping_ms, conn.pong_us, conn.round) = (Some(ms), read, at);
        drop(conns);
        r.shared.judge(&r.core);
    }
    let accepted = r.shared.supervisor.lock().rounds.get(&round).is_some_and(|s| s.accepted);
    assert!(accepted, "a later round's pong rated an earlier round's");
    stopped(&r).await;
}

/// Opus D r1 minor-1 (a), DEC-2900: a later round's bad connection judged in the same pass as a
/// less bad one of an earlier round, which waits on its unanswered round-mate, waits too: earlier
/// rounds are decided first, as legacy's later round starts only once the earlier one ended.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_worse_bad_peer_waits_on_an_earlier_waiting_one_judged_in_the_same_pass() {
    let (r, _d, _clock, [u, _m, w], _) = three().await;
    let round = r.shared.conns.lock()[&u.id()].round;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    set_pong(&r, &u, round, 1000, 1);
    set_pong(&r, &w, round + 1, 2000, 2);
    r.shared.judge(&r.core);
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "the earlier one did not wait");
    assert!(!w.disconnect_requested(), "closed while its earlier round was undecided");
    stopped(&r).await;
}

/// Opus D r1 minor-1 (b), DEC-2900: P3 in one pass. The earlier round kept A, which left; its bad
/// U and a later round's worse bad W are judged in one pass. Legacy stashes U and keeps W as its
/// round's last resort.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_worse_bad_peer_is_the_last_resort_when_judged_with_an_earlier_stashed_one()
{
    let (r, d, _clock, [u, a, w], [at_u, at_a, at_w]) = three().await;
    let round = r.shared.conns.lock()[&u.id()].round;
    set_pong(&r, &a, round, 1, 0);
    r.shared.judge(&r.core);
    assert!(r.shared.supervisor.lock().rounds[&round].accepted, "A was not kept");
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    d.cue(at_a, Cue::Refuse(OpenError::AlreadyConnected));
    d.fars.lock()[&at_a].1.close();
    gone(&r, &a).await;
    set_pong(&r, &u, round, 1000, 1);
    set_pong(&r, &w, round + 1, 2000, 2);
    r.shared.judge(&r.core);
    assert!(u.disconnect_requested(), "U of a round that kept one was kept");
    assert!(!w.disconnect_requested(), "the later round's last resort was closed");
    gone(&r, &u).await;
    assert_eq!(r.connected_peers(), [at_w]);
    for at in [at_u, at_w] {
        assert!(!penalised(&r, at), "{at}: penalised");
    }
    stopped(&r).await;
}

/// Opus D r1 minor-2, DEC-2900: a spared connection (its first pong read across a read-block) is
/// never bad, so a faster pong read before it and judged a pass later does not rate it again.
#[tokio::test(start_paused = true)]
async fn a_spared_peer_is_not_rated_again_by_a_pong_read_before_it() {
    let (r, _d, _clock, [x, y], _) = one_round().await;
    let round = r.shared.conns.lock()[&y.id()].round;
    r.shared.conns.lock().get_mut(&y.id()).expect("admitted").ping_blocked = true;
    set_pong(&r, &y, round, 1100, 2);
    r.shared.judge(&r.core);
    assert!(!y.disconnect_requested(), "closed at its own pong");
    set_pong(&r, &x, round, 10, 1);
    r.shared.judge(&r.core);
    assert!(!y.disconnect_requested(), "a spared one was rated again and closed");
    assert!(!x.disconnect_requested(), "the faster one was closed");
    stopped(&r).await;
}

/// Opus D r1 n-1, N-4's other direction (DEC-2900): legacy decides an earlier round before a later
/// one starts, so an earlier round's 10 ms pong, read after a later round's 1100 ms one, rates it.
#[tokio::test(start_paused = true)]
async fn an_earlier_rounds_pong_read_later_rates_a_later_rounds() {
    let (r, _d, _clock, [y, x], _) = pair().await;
    let round = r.shared.conns.lock()[&y.id()].round;
    set_pong(&r, &y, round + 1, 1100, 1);
    set_pong(&r, &x, round, 10, 5);
    r.shared.judge(&r.core);
    assert!(y.disconnect_requested(), "an earlier round's pong did not rate a later one");
    assert!(!x.disconnect_requested(), "the faster one was closed");
    stopped(&r).await;
}

/// Opus D r1 n-4, DEC-2900: a later round's bad connection timed out while it waits on an earlier
/// round's unjudged one is closed with no back-off, as the earlier round's open one is the set
/// (legacy never admits it); the earlier one is then its round's last resort.
#[tokio::test(start_paused = true)]
async fn a_later_rounds_bad_peer_timed_out_while_waiting_on_an_earlier_one_is_not_penalised() {
    let (r, d, clock, [u, w], [at_u, at_w]) = later_round().await;
    pong(&r, &d, &clock, at_w, 1).await;
    let judged = || r.shared.supervisor.lock().judged.contains(&w.id());
    assert!(ticks(&r, &[&u], judged).await, "the later round's pong was not judged");
    assert!(!w.disconnect_requested(), "a later round's bad peer did not wait on an earlier one");
    assert!(send_to(&r, &report(&r, &w), qrinfo()), "sent");
    let closed = ticks(&r, &[&u], || w.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "the earlier one was judged");
    assert!(!owed(&r, at_w), "owed a back-off beside an earlier round's open one");
    gone(&r, &w).await;
    tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
    assert!(!u.disconnect_requested(), "the earlier round's last resort was closed");
    assert_eq!(r.connected_peers(), [at_u]);
    assert!(!penalised(&r, at_w), "kicked a later round's peer beside an earlier round's one");
    stopped(&r).await;
}

/// A started router with `max_peers` 3 and three admitted connections of one fill round.
async fn three() -> (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 3], [SocketAddr; 3]) {
    let mut config = v1();
    config.max_peers = 3;
    let (r, d, clock) = dialling(&config);
    let ats: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let a = admitted(&r, &d, ats[0]).await;
    let b = admitted(&r, &d, ats[1]).await;
    let c = admitted(&r, &d, ats[2]).await;
    (r, d, clock, [a, b, c], ats)
}

/// Sets a connection's round and first pong, `ms` read at `read`, for the next judge pass.
fn set_pong(r: &SpvRouter, peer: &PeerHandle, round: u64, ms: u32, read: i64) {
    let mut conns = r.shared.conns.lock();
    let conn = conns.get_mut(&peer.id()).expect("open");
    (conn.round, conn.ping_ms, conn.pong_us) = (round, Some(ms), read);
}

/// A started router with `max_peers` 2: U of one fill round and W of a later one, with a best of
/// 10 ms preset. A round never dials while one is undecided (BL-1195), so W's round is moved.
async fn later_round() -> (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 2], [SocketAddr; 2]) {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_u, at_w]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let u = admitted(&r, &d, at_u).await;
    let w = admitted(&r, &d, at_w).await;
    r.shared.conns.lock().get_mut(&w.id()).expect("admitted").round += 1;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    (r, d, clock, [u, w], [at_u, at_w])
}

/// An untracked `getqrinfo`, which only the generic progress rule times out.
fn qrinfo() -> NetworkMessage {
    NetworkMessage::GetQRInfo(GetQRInfo {
        base_block_hashes: vec![],
        block_request_hash: BlockHash::dummy(2),
        extra_share: false,
    })
}

/// Lets up to a minute pass in half flow ticks, moving each of `unjudged`'s block counts every
/// half tick so every flow pass moves its pong deadline, until `done`; whether it came.
async fn ticks(r: &SpvRouter, unjudged: &[&PeerHandle], mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..480 {
        for peer in unjudged {
            if let Some(c) = r.shared.conns.lock().get_mut(&peer.id()) {
                c.blocks += 1;
            }
        }
        tokio::time::sleep(FLOW_TICK / 2).await;
        if done() {
            return true;
        }
    }
    false
}

/// How many times `at` was dialled.
fn dials(d: &Double, at: SocketAddr) -> usize {
    d.opened().iter().filter(|opened| **opened == at).count()
}

/// Whether `at` took the kick back-off, as its round's last resort, and was not dialled again.
fn kick_backed_off(r: &SpvRouter, d: &Double, at: SocketAddr) -> bool {
    r.shared.backoff.lock().contains_key(&at) && dials(d, at) == 1
}

/// Answers `w`'s first ping a second of node time later, once `mates` were admitted after the
/// node clock moved, so only `w`'s round trip takes that second, and waits until the router has
/// it.
async fn late_pong(
    r: &SpvRouter,
    d: &Double,
    clock: &Shifted,
    w: SocketAddr,
    mates: &[SocketAddr],
) {
    let mut far = Far::new(r, d.fars.lock()[&w].1.clone());
    until(|| far.count("ping") > 0).await;
    clock.node.fetch_add(1, Ordering::Relaxed);
    for at in mates {
        admitted(r, d, *at).await;
    }
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    let peer = d.fars.lock()[&w].0.clone();
    until(|| r.shared.conns.lock().get(&peer.id()).is_none_or(|c| c.ping_ms.is_some())).await;
}

/// A connection of one fill round with a best of 10 ms preset, waiting on its unjudged round-mate
/// with a 1 s first pong, then timed out for an untracked request while the round-mate's deadline
/// keeps moving; the round-mate's own first ping is answered as the test chooses.
async fn timed_out_waiting(
) -> (SpvRouter, Arc<Double>, Arc<Shifted>, [PeerHandle; 2], [SocketAddr; 2]) {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_w, at_u]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let w = admitted(&r, &d, at_w).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    late_pong(&r, &d, &clock, at_w, &[at_u]).await;
    let u = d.fars.lock()[&at_u].0.clone();
    let round = |conns: &HashMap<_, Conn>| (conns[&w.id()].round, conns[&u.id()].round);
    let (first, second) = round(&r.shared.conns.lock());
    assert_eq!(first, second, "dialled in two rounds");
    assert!(send_to(&r, &report(&r, &w), qrinfo()), "sent");
    let closed = ticks(&r, &[&u], || w.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "its round-mate was judged");
    (r, d, clock, [w, u], [at_w, at_u])
}

/// Opus r1 m-1 effect 1 (DEC-2802, DEC-2813): a connection waiting on its round with a bad first
/// pong, timed out while its round-mate is unjudged, is closed with no back-off, as legacy never
/// times out a completion its round has not decided. Its round then keeps the round-mate, so it
/// is never backed off, and its address is dialled again (accept's clear).
#[tokio::test(start_paused = true)]
async fn a_waiting_bad_peer_timed_out_is_not_penalised_when_its_round_mate_passes() {
    let (r, d, clock, [_w, u], [at_w, at_u]) = timed_out_waiting().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer its round replaced");
    pong(&r, &d, &clock, at_u, 0).await;
    let redialled = within(|| dials(&d, at_w) > 1).await;
    assert!(redialled, "an owed address stayed skipped after its round kept another");
    assert!(!penalised(&r, at_w), "an owed peer was backed off after its round kept another");
    assert!(!u.disconnect_requested(), "the passing one was closed");
    stopped(&r).await;
}

/// Opus r1 m-1 effect 1 in m-3's shape (DEC-2809, DEC-2813): a connection waiting on a round
/// still dialling, timed out then, is closed with no back-off, and is never backed off once the
/// round keeps the late round-mate; its address is dialled again (accept's clear).
#[tokio::test(start_paused = true)]
async fn a_waiting_bad_peer_timed_out_while_its_round_dials_is_not_penalised_when_it_passes() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let [at_w, at_c]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let w = admitted(&r, &d, at_w).await;
    until(|| d.fars.lock().contains_key(&at_c)).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    pong(&r, &d, &clock, at_w, 1).await;
    assert!(send_to(&r, &report(&r, &w), qrinfo()), "sent");
    let closed = within(|| w.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    assert!(!penalised(&r, at_w), "kicked a waiting peer its dialling round replaced");
    let c = admitted(&r, &d, at_c).await;
    pong(&r, &d, &clock, at_c, 0).await;
    let redialled = within(|| dials(&d, at_w) > 1).await;
    assert!(redialled, "an owed address stayed skipped after its round kept another");
    assert!(!penalised(&r, at_w), "an owed peer was backed off after its round kept another");
    assert!(!c.disconnect_requested(), "the passing one was closed");
    stopped(&r).await;
}

/// R4-b and the judge's keep branch (DEC-2813): of two unanswered connections of one round, the
/// earlier times out first and is closed with no back-off while the later is unjudged; when the
/// later then reaches its deadline unanswered, legacy keeps the earlier as its last resort and
/// kicks it, so the earlier is backed off and the later closed for bad lag with none.
#[tokio::test(start_paused = true)]
async fn a_timed_out_unanswered_peer_is_kicked_when_its_later_round_mate_fails_too() {
    let (r, _d, _clock, [u1, u2], [at_u1, at_u2]) = one_round().await;
    assert!(send_to(&r, &report(&r, &u1), qrinfo()), "sent");
    let closed = ticks(&r, &[&u1, &u2], || u1.disconnect_requested()).await;
    assert!(closed, "the earlier one never timed out");
    assert!(!u2.disconnect_requested(), "the later one went with it");
    let closed = within(|| u2.disconnect_requested()).await;
    assert!(closed, "kept the later unanswered one as the last resort");
    assert!(penalised(&r, at_u1), "the earlier unanswered one lost its last-resort kick");
    assert!(!penalised(&r, at_u2), "the later one's bad-lag close penalised it");
    stopped(&r).await;
}

/// R4-a (DEC-2813): of two unanswered connections of one round timed out in one timer pass, the
/// earlier, legacy's last resort, is kicked and the later closed with no back-off, whichever the
/// pass meets first. The earlier is admitted first here and comes first in the pass.
#[tokio::test(start_paused = true)]
async fn of_two_unanswered_timed_out_together_the_earlier_is_kicked() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, _clock) = dialling(&config);
    let both: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    until(|| both.iter().all(|at| d.fars.lock().contains_key(at))).await;
    let order = |at: &SocketAddr| {
        let id = d.fars.lock()[at].0.id();
        r.core.peers().iter().position(|p| p.id() == id)
    };
    let [first, second] = if order(&both[0]) < order(&both[1]) {
        both
    } else {
        [both[1], both[0]]
    };
    let early = admitted(&r, &d, first).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let late = admitted(&r, &d, second).await;
    for peer in [&early, &late] {
        assert!(send_to(&r, &report(&r, peer), qrinfo()), "sent");
    }
    let both_closed = || early.disconnect_requested() && late.disconnect_requested();
    let closed = ticks(&r, &[&early, &late], both_closed).await;
    assert!(closed, "not both timed out");
    assert!(penalised(&r, first), "kicked the later of two unanswered");
    assert!(!penalised(&r, second), "both were kicked");
    stopped(&r).await;
}

/// Opus r1 m-2, R4-c' (the timer's side, DEC-2813): a connection whose round kept another, which
/// was then timed out and kicked a pass earlier, is closed with no back-off when it times out
/// unjudged, as legacy never admitted it.
#[tokio::test(start_paused = true)]
async fn a_timed_out_peer_whose_round_kept_another_is_not_penalised_a_pass_later() {
    let (r, d, clock, [b, c], [at_b, at_c]) = one_round().await;
    pong(&r, &d, &clock, at_c, 0).await;
    assert!(send_to(&r, &report(&r, &c), qrinfo()), "sent");
    let kicked = ticks(&r, &[&b], || c.disconnect_requested()).await;
    assert!(kicked, "the kept one never timed out");
    assert!(penalised(&r, at_c), "the kept one lost its kick");
    assert!(send_to(&r, &report(&r, &b), qrinfo()), "sent");
    let closed = ticks(&r, &[&b], || b.disconnect_requested()).await;
    assert!(closed, "the silent one never timed out");
    assert!(!penalised(&r, at_b), "kicked a peer its round had already replaced");
    stopped(&r).await;
}

/// Opus r2 m-2, its earlier round's side (DEC-2813): an earlier round's only connection, unjudged
/// and timed out while a later round's connection is open and judged good, is legacy's last
/// resort, which its monitor kicks: the later round's connection never decides it.
#[tokio::test(start_paused = true)]
async fn an_earlier_rounds_last_resort_is_kicked_with_a_later_rounds_peer_open() {
    let (r, d, clock, [u, w], [at_u, at_w]) = later_round().await;
    pong(&r, &d, &clock, at_w, 0).await;
    assert!(send_to(&r, &report(&r, &u), qrinfo()), "sent");
    let closed = ticks(&r, &[&u], || u.disconnect_requested()).await;
    assert!(closed, "the earlier one never timed out");
    assert!(
        penalised(&r, at_u),
        "an earlier round's last resort lost its kick to a later round's peer"
    );
    assert!(!w.disconnect_requested(), "the later round's connection was closed");
    stopped(&r).await;
}

/// R4-d (DEC-2813), in its deterministic form: a judged connection of an earlier round that the
/// timer pass itself closes with no back-off, its sends stalled, no longer counts as the set for
/// an unjudged culprit of a later round kicked in the same pass. Legacy's per-write
/// close removed it, so the unjudged one is its round's last resort, which the monitor kicks. The
/// flow task's bad-lag close inside a pass, R4-d's other form, needs a multi-thread runtime and
/// is decided by the same line.
#[tokio::test(start_paused = true)]
async fn a_judged_peer_closed_by_the_pass_for_its_sends_does_not_spare_an_unjudged_one() {
    let r = router();
    let attach = |ip| attach_with(&r, ip, ConnectionType::OutboundFullRelay, Permissions::NONE);
    let ((o, ours, theirs), (x, _, x_far)) = (attach(IP), attach(IP2));
    let order = |p: &PeerHandle| r.core.peers().iter().position(|q| q.id() == p.id());
    assert!(order(&o) < order(&x), "the pass would meet the unjudged one first");
    let fars = [Far::new(&r, theirs), Far::new(&r, x_far)];
    for far in &fars {
        far.send("version", &version_payload(&r, 1));
        far.send("verack", &[]);
    }
    until(|| [&o, &x].iter().all(|p| r.connected_peers().contains(&addr_of(&r, p)))).await;
    for (peer, round, judged) in [(&o, 0, true), (&x, 1, false)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        conn.round = round;
        if judged {
            (conn.judge_at, conn.ping_ms) = (None, Some(1));
        }
    }
    let [at_o, at_x] = [&o, &x].map(|p| addr_of(&r, p));
    // Idle passes first, so `x`'s silence is timed from the pass before its request and ends
    // eleven passes later. `o`'s sends stall six passes later, which end five passes after that.
    tokio::time::sleep(TIMER_TICK * 3).await;
    assert!(send_to(&r, &report(&r, &x), qrinfo()), "sent");
    tokio::time::sleep(TIMEOUT - WRITE_TIMEOUT).await;
    until(|| o.send_queue_empty()).await;
    ours.set_send_budget(Some(0));
    internal(&r.core, &o, 1);
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if o.disconnect_requested() || x.disconnect_requested() {
            break;
        }
    }
    assert!(o.disconnect_requested() && x.disconnect_requested(), "not both closed in one pass");
    assert!(!penalised(&r, at_o), "the send-stalled one was penalised");
    let kicked = penalised(&r, at_x);
    assert!(kicked, "a judged peer the pass closed for its sends spared an unjudged last resort");
}

/// Opus r1 m-1 (DEC-2819): a waiting culprit's round-mate whose bad first pong is stored but not
/// yet judged is undecided, so the culprit is owed, not stashed. The judge then keeps the better
/// as legacy's last resort: the culprit takes the back-off and the round-mate is closed for bad
/// lag, as legacy stashes it.
#[tokio::test(start_paused = true)]
async fn a_waiting_peer_timed_out_beside_a_stored_unjudged_pong_is_owed() {
    let r = router();
    let attach = |ip| attach_with(&r, ip, ConnectionType::OutboundFullRelay, Permissions::NONE);
    let ((x, _, x_far), (m, _, m_far)) = (attach(IP), attach(IP2));
    let fars = [Far::new(&r, x_far), Far::new(&r, m_far)];
    for far in &fars {
        far.send("version", &version_payload(&r, 1));
        far.send("verack", &[]);
    }
    until(|| [&x, &m].iter().all(|p| r.connected_peers().contains(&addr_of(&r, p)))).await;
    let (at_x, at_m) = (addr_of(&r, &x), addr_of(&r, &m));
    let due = r.core.clock().steady() + Duration::from_secs(3);
    for (peer, ping) in [(&x, 1000), (&m, 5000)] {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("admitted");
        (conn.round, conn.ping_ms, conn.pong_us, conn.judge_at) = (1, Some(ping), 1, Some(due));
    }
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    r.shared.supervisor.lock().judged.insert(x.id());
    assert!(send_to(&r, &report(&r, &x), qrinfo()), "sent");
    let closed = within(|| x.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    assert!(!penalised(&r, at_x), "kicked a waiting peer at its timeout");
    let owed = r
        .shared
        .supervisor
        .lock()
        .rounds
        .get(&1)
        .is_some_and(|s| s.owed.iter().any(|o| o.1 == Some(at_x)));
    assert!(owed, "a stored unjudged round-mate stashed a better waiting one");
    r.shared.judge(&r.core);
    assert!(m.disconnect_requested(), "kept the worse round-mate over the owed one");
    assert!(r.shared.backoff.lock().contains_key(&at_x), "the owed one lost its back-off");
    assert!(!penalised(&r, at_m), "the bad-lag close penalised the round-mate");
}

/// The timer's step 3 (DEC-2813): an unjudged connection timed out as its round's last resort,
/// with an owed round-mate that outranks it, gives that owed one the back-off and is closed with
/// none, as legacy kept the owed one, kicked it, and never admitted the unjudged one.
#[tokio::test(start_paused = true)]
async fn an_owed_peer_outranking_a_timed_out_last_resort_takes_its_back_off() {
    let (r, d, _clock, [_w, u], [at_w, at_u]) = timed_out_waiting().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer at its timeout");
    assert!(send_to(&r, &report(&r, &u), qrinfo()), "sent");
    let closed = ticks(&r, &[&u], || u.disconnect_requested()).await;
    assert!(closed, "the unjudged one never timed out");
    assert!(kick_backed_off(&r, &d, at_w), "the owed one, legacy's last resort, lost its back-off");
    assert!(!penalised(&r, at_u), "kicked the unanswered one legacy never admitted");
    stopped(&r).await;
}

/// The judge's keep branch (DEC-2813): an unjudged connection that reaches its deadline
/// unanswered as its round's last resort, with an owed round-mate that outranks it, is closed for
/// bad lag and probed, and the owed one takes the back-off.
#[tokio::test(start_paused = true)]
async fn an_owed_peer_outranking_an_unanswered_last_resort_takes_the_back_off() {
    let (r, d, _clock, [_w, u], [at_w, at_u]) = timed_out_waiting().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer at its timeout");
    let closed = within(|| u.disconnect_requested()).await;
    assert!(closed, "kept the unanswered one where its owed round-mate was the last resort");
    assert!(kick_backed_off(&r, &d, at_w), "the owed one lost its back-off");
    assert!(!penalised(&r, at_u), "the bad-lag close penalised it");
    assert!(r.shared.supervisor.lock().probed.contains_key(&at_u), "not probed");
    stopped(&r).await;
}

/// The judge's per-pass settlement with an empty set (DEC-2813): an owed connection whose round
/// is left with no connection is its round's last resort, which legacy kicks, so it is backed off
/// once its round-mate leaves, and not before.
#[tokio::test(start_paused = true)]
async fn an_owed_peer_is_backed_off_when_its_round_is_left_empty() {
    let (r, d, _clock, [_w, u], [at_w, at_u]) = timed_out_waiting().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer at its timeout");
    d.fars.lock()[&at_u].1.close();
    gone(&r, &u).await;
    let settled = within(|| kick_backed_off(&r, &d, at_w)).await;
    assert!(settled, "an owed peer whose round was left empty lost its back-off");
    stopped(&r).await;
}

/// The judge's per-pass settlement with a set (DEC-2813): an owed connection whose round keeps a
/// round-mate, here one whose first pong over the line was read after a read-block and is spared,
/// is cleared with no back-off, and its address is dialled again.
#[tokio::test(start_paused = true)]
async fn an_owed_peer_is_cleared_when_its_round_keeps_a_spared_one() {
    let (r, d, clock, [_w, u], [at_w, at_u]) = timed_out_waiting().await;
    assert!(!penalised(&r, at_w), "kicked a waiting peer at its timeout");
    assert!(r.shared.conns.lock()[&u.id()].ping_blocked, "never read-blocked");
    pong(&r, &d, &clock, at_u, 2).await;
    let redialled = within(|| dials(&d, at_w) > 1).await;
    assert!(redialled, "an owed address stayed skipped after its round kept another");
    assert!(!u.disconnect_requested(), "a spared pong over the line was closed");
    assert!(!penalised(&r, at_w), "an owed peer was backed off though its round kept another");
    stopped(&r).await;
}

/// The dial skip (DEC-2813): an address closed with no back-off while its round may still keep
/// it is not dialled again until its round settles, as legacy dials no address of a round still
/// running.
#[tokio::test(start_paused = true)]
async fn an_owed_address_is_not_dialled_until_its_round_settles() {
    let (r, d, _clock, [u1, u2], [at_u1, _]) = one_round().await;
    assert!(send_to(&r, &report(&r, &u1), qrinfo()), "sent");
    let closed = ticks(&r, &[&u1, &u2], || u1.disconnect_requested()).await;
    assert!(closed, "the earlier one never timed out");
    let redialled = ticks(&r, &[&u2], || dials(&d, at_u1) > 1).await;
    assert!(!redialled, "dialled an owed address before its round settled");
    stopped(&r).await;
}

/// R-o1 (DEC-2813): a connection whose first pong is stored is taken by the judge within one
/// flow tick, so a culprit is kicked as decided before its judgement for at most that long. Each
/// pong is read at a different offset from the flow tick.
#[tokio::test(start_paused = true)]
async fn a_stored_first_pong_is_judged_within_one_flow_tick() {
    let step = Duration::from_millis(10);
    let mut widest = Duration::ZERO;
    for n in 0..=25u32 {
        let (r, d, _clock, [a, _b], [at_a, _]) = pair().await;
        let mut far = Far::new(&r, d.fars.lock()[&at_a].1.clone());
        until(|| far.count("ping") > 0).await;
        tokio::time::sleep(step * n + Duration::from_millis(1)).await;
        let nonce = far.last("ping").expect("our ping");
        far.send("pong", &nonce);
        let conn =
            |r: &SpvRouter| r.shared.conns.lock().get(&a.id()).map(|c| (c.ping_ms, c.judge_at));
        tokio::time::timeout(FLOW_TICK * 4, async {
            while conn(&r).is_some_and(|c| c.0.is_none()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the first pong was never stored");
        let stored = tokio::time::Instant::now();
        tokio::time::timeout(FLOW_TICK * 4, async {
            while conn(&r).is_some_and(|c| c.1.is_some()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("a stored first pong was never judged");
        widest = widest.max(stored.elapsed());
        stopped(&r).await;
    }
    eprintln!("R-o1: the widest wait from a stored first pong to its judgement was {widest:?}");
    assert!(widest <= FLOW_TICK, "a stored first pong waited {widest:?} for the judge");
}

/// Accept's clear (DEC-2813): an owed connection's round that keeps a round-mate never backs it
/// off, as legacy stashes it, though the kept one leaves before its round's last unjudged one is
/// closed and the round is left with no connection.
#[tokio::test(start_paused = true)]
async fn an_owed_peer_is_cleared_when_its_round_keeps_one_that_then_leaves() {
    let mut config = v1();
    config.max_peers = 3;
    let (r, d, clock) = dialling(&config);
    let [at_w, at_u, at_v]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let w = admitted(&r, &d, at_w).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    late_pong(&r, &d, &clock, at_w, &[at_u, at_v]).await;
    let [u, v] = [at_u, at_v].map(|at| d.fars.lock()[&at].0.clone());
    let rounds: HashSet<_> =
        [&w, &u, &v].iter().map(|p| r.shared.conns.lock()[&p.id()].round).collect();
    assert_eq!(rounds.len(), 1, "dialled in more than one round");
    assert!(send_to(&r, &report(&r, &w), qrinfo()), "sent");
    let closed = ticks(&r, &[&u, &v], || w.disconnect_requested()).await;
    assert!(closed, "the waiting one never timed out");
    assert!(!penalised(&r, at_w), "kicked a waiting peer at its timeout");
    pong(&r, &d, &clock, at_v, 0).await;
    let kept = ticks(&r, &[&u], || r.shared.conns.lock()[&v.id()].judge_at.is_none()).await;
    assert!(kept, "the passing one was never judged");
    d.fars.lock()[&at_v].1.close();
    gone(&r, &v).await;
    let closed = within(|| u.disconnect_requested()).await;
    assert!(closed, "kept a bad peer after its round kept one");
    tokio::time::sleep(FLOW_TICK * 2).await;
    assert!(!penalised(&r, at_w), "an owed peer was backed off though its round had kept one");
    stopped(&r).await;
}

/// `b` (made a reserve if `reserve`) is parked across a flow pass and freed just after
/// it. With `pong`, its first pong comes half a tick later, past a deadline 10 ms after that pass;
/// returns whether it was stored. Without, its deadline is set 10 s after that pass and the
/// return is whether the next pass moved it.
async fn parked_across_a_pass(reserve: bool, pong: bool) -> bool {
    let (r, d, clock, [a, b], [_, at_b]) = pair().await;
    let mut far = Far::new(&r, d.fars.lock()[&at_b].1.clone());
    until(|| far.count("ping") > 0).await;
    if reserve {
        let mut conns = r.shared.conns.lock();
        let c = conns.get_mut(&b.id()).expect("admitted");
        c.reserve = c.admitted.take();
    }
    let id = report(&r, &b).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    if let Some(c) = r.shared.conns.lock().get_mut(&b.id()) {
        (c.blocks, c.ping_blocked) = (c.blocks + 1, true);
    }
    after_a_pass(&r, &a).await;
    let pass = r.core.clock().steady();
    r.shared.ledger.unblock(id, BlockReason::Park, r.core.clock().steady());
    r.shared.wake.notify_waiters();
    tokio::time::sleep(FLOW_TICK / 2).await;
    let due = pass
        + if pong {
            Duration::from_millis(10)
        } else {
            Duration::from_secs(10)
        };
    r.shared.conns.lock().get_mut(&b.id()).expect("open").judge_at = Some(due);
    let result = if pong {
        let nonce = far.last("ping").expect("our ping");
        clock.node.fetch_add(1, Ordering::Relaxed);
        far.send("pong", &nonce);
        until(|| b.last_ping_us() > 0).await;
        r.shared.conns.lock()[&b.id()].ping_ms.is_some()
    } else {
        tokio::time::sleep(FLOW_TICK).await;
        r.shared.conns.lock()[&b.id()].judge_at != Some(due)
    };
    stopped(&r).await;
    result
}

#[tokio::test(start_paused = true)]
async fn an_admitted_peer_parked_across_a_pass_keeps_a_pong_within_the_next_deadline() {
    assert!(parked_across_a_pass(false, true).await, "admitted: pong dropped");
}

#[tokio::test(start_paused = true)]
async fn a_reserve_parked_across_a_pass_keeps_a_pong_within_the_next_deadline() {
    assert!(parked_across_a_pass(true, true).await, "reserve: pong dropped");
}

#[tokio::test(start_paused = true)]
async fn an_admitted_peer_parked_across_a_pass_has_its_deadline_moved_by_the_next() {
    assert!(parked_across_a_pass(false, false).await, "admitted: next pass did not move it");
}

#[tokio::test(start_paused = true)]
async fn a_reserve_parked_across_a_pass_has_its_deadline_moved_by_the_next() {
    assert!(parked_across_a_pass(true, false).await, "reserve: next pass did not move it");
}

/// BL-1195 item 1 (R1-d's slot case, r1 minor-4's widened case) and item 6: no later round dials
/// while an earlier round's reserve is undecided, as legacy's next round starts only once the
/// earlier one ended. The reserve then joins the set its round's leaver left short, where a later
/// round's admission would have taken the slot and closed it as full.
#[tokio::test(start_paused = true)]
async fn no_round_dials_while_an_earlier_rounds_reserve_is_undecided() {
    for max in [1, 2] {
        let mut config = v1();
        config.max_peers = max;
        let (r, d, clock) = dialling(&config);
        let ats = known(&r, max as usize + 1);
        let (at_a, at_v) = (ats[0], ats[max as usize]);
        r.start().await;
        let mut set = vec![];
        for at in &ats[..max as usize] {
            set.push(admitted(&r, &d, *at).await);
        }
        let v = answer(&r, &d, at_v, full()).await;
        until(|| r.shared.conns.lock().get(&v.id()).is_some_and(|c| c.reserve.is_some())).await;
        for at in &ats[1..max as usize] {
            pong(&r, &d, &clock, *at, 0).await;
        }
        let at_w = known(&r, 1)[0];
        d.cue(at_a, Cue::Refuse(OpenError::AlreadyConnected));
        d.fars.lock()[&at_a].1.close();
        gone(&r, &set[0]).await;
        tokio::time::sleep(FLOW_TICK * 4).await;
        assert_eq!(d.opens_of(at_w), 0, "{max}: dialled beside an earlier round's open reserve");
        pong(&r, &d, &clock, at_v, 0).await;
        until(|| r.connected_peers().contains(&at_v)).await;
        assert!(!v.disconnect_requested(), "{max}: the earlier round's reserve was closed");
        stopped(&r).await;
    }
}

/// BL-1195 item 6 (DEC-2907 (1), DEC-2944): rd2_p1's shape. An earlier round's bad reserve, its
/// round's last resort once its round-mate leaves, holds back every later round while undecided,
/// then joins as legacy's last resort instead of being closed as full beside a later admission.
#[tokio::test(start_paused = true)]
async fn an_earlier_rounds_bad_last_resort_reserve_joins_before_any_later_round() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, clock) = dialling(&config);
    let [at_a, at_v]: [SocketAddr; 2] = known(&r, 2).try_into().expect("two peers");
    r.start().await;
    let a = admitted(&r, &d, at_a).await;
    let v = answer(&r, &d, at_v, full()).await;
    until(|| r.shared.conns.lock().get(&v.id()).is_some_and(|c| c.reserve.is_some())).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    let at_w = known(&r, 1)[0];
    d.cue(at_a, Cue::Refuse(OpenError::AlreadyConnected));
    d.fars.lock()[&at_a].1.close();
    gone(&r, &a).await;
    tokio::time::sleep(FLOW_TICK * 4).await;
    assert_eq!(d.opens_of(at_w), 0, "dialled beside an earlier round's bad open reserve");
    pong(&r, &d, &clock, at_v, 1).await;
    until(|| r.connected_peers().contains(&at_v)).await;
    assert!(r.shared.conns.lock()[&v.id()].ping_ms >= Some(1000), "not a bad lag");
    assert!(!v.disconnect_requested(), "the earlier round's last resort was closed");
    assert!(!r.shared.supervisor.lock().probed.contains_key(&at_v), "probed");
    assert_eq!(d.opens_of(at_w), 0, "a later round dialled into the full set");
    stopped(&r).await;
}

/// BL-1195 item 1 (R1-d's one-connection case): a short set dials no later round while an earlier
/// round's connection is unjudged, and dials at once when it is judged, as legacy's next round
/// starts only once the earlier one ended and keeps a wake that came during it.
#[tokio::test(start_paused = true)]
async fn no_round_dials_while_an_earlier_one_is_unjudged() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let at_u = known(&r, 1)[0];
    r.start().await;
    let u = admitted(&r, &d, at_u).await;
    let at_w = known(&r, 1)[0];
    tokio::time::sleep(FILL_TICK * 2).await;
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "judged");
    assert_eq!(d.opens_of(at_w), 0, "dialled a later round beside an unjudged one");
    pong(&r, &d, &clock, at_u, 0).await;
    let dialled = within(|| d.opens_of(at_w) == 1).await;
    assert!(dialled, "the wake was lost");
    stopped(&r).await;
}

/// BL-1195 item 5 and DEC-2934 (3): a swap round waits while an earlier round's connection is
/// unjudged, so that one's faster pong rates the replacement first, as legacy's: the replacement
/// is then bad at its own pong, and the slow one stays with no swap spent.
#[tokio::test(start_paused = true)]
async fn a_swap_round_waits_while_an_earlier_one_is_unjudged() {
    let mut config = v1();
    config.max_peers = 3;
    let (r, d, _clock) = dialling(&config);
    let [at_a, at_s, at_q]: [SocketAddr; 3] = known(&r, 3).try_into().expect("three peers");
    r.start().await;
    let a = admitted(&r, &d, at_a).await;
    let s = admitted(&r, &d, at_s).await;
    let q = admitted(&r, &d, at_q).await;
    let round = r.shared.conns.lock()[&q.id()].round;
    let far = r.core.clock().steady() + Duration::from_secs(3600);
    r.shared.conns.lock().get_mut(&q.id()).expect("open").judge_at = Some(far);
    set_pong(&r, &a, round, 400, 1);
    set_pong(&r, &s, round, 400, 2);
    r.shared.judge(&r.core);
    let at_n = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &q, 1_000_000).await;
    measure(&r, &s, 100_000).await;
    tokio::time::sleep(FILL_TICK * 2).await;
    assert_eq!(d.opens_of(at_n), 0, "a swap round dialled beside an unjudged one");
    set_pong(&r, &q, round, 10, 4);
    r.shared.judge(&r.core);
    let n = admitted(&r, &d, at_n).await;
    set_pong(&r, &n, round + 1, 1100, 5);
    r.shared.judge(&r.core);
    assert!(n.disconnect_requested(), "kept a replacement over the earlier round's line");
    assert!(!s.disconnect_requested(), "swapped out for a bad replacement");
    assert_eq!(swapped_at(&r), None, "a failed swap spent the cooldown");
    stopped(&r).await;
}

async fn attached(r: &SpvRouter, kinds: &[ConnectionType]) -> (Vec<PeerHandle>, Vec<Far>) {
    let (mut peers, mut fars) = (vec![], vec![]);
    for (ip, kind) in [IP, IP2].into_iter().zip(kinds) {
        let (peer, _ours, theirs) = attach_with(r, ip, *kind, Permissions::NONE);
        let far = Far::new(r, theirs);
        far.send("version", &version_payload(r, 1));
        far.send("verack", &[]);
        peers.push(peer);
        fars.push(far);
    }
    until(|| peers.iter().all(|p| r.connected_peers().contains(&addr_of(r, p)))).await;
    r.shared.supervisor.lock().bests = vec![((0, i64::MIN), 10)];
    (peers, fars)
}

/// Sets `peer` of round 1 with `ping` stored, its deadline to come, and judged if `judged`.
fn stored(r: &SpvRouter, peer: &PeerHandle, ping: Option<u32>, judged: bool) {
    let at = r.core.clock().steady() + Duration::from_secs(3);
    let mut conns = r.shared.conns.lock();
    let c = conns.get_mut(&peer.id()).expect("admitted");
    (c.round, c.ping_ms, c.pong_us, c.judge_at) = (1, ping, 1, Some(at));
    drop(conns);
    if judged {
        r.shared.supervisor.lock().judged.insert(peer.id());
    }
}

/// Whether the timer kicks `x` timed out, with `kicked` closed by the same pass.
fn kicks(r: &SpvRouter, x: &PeerHandle, kicked: &[&PeerHandle]) -> bool {
    let outs = r.shared.outs(&r.core);
    let out = outs.iter().find(|o| o.peer.id() == x.id()).expect("open");
    let kicked: HashSet<_> = kicked.iter().map(|p| p.id()).collect();
    r.shared.kicks(out, &outs, &kicked, r.core.clock().steady())
}

/// BL-1195 item 3 (R-o5), a mixed round: a manual connection timed out while it waits on its
/// unanswered round-mate is owed with no address, so the round-mate, timed out later, is closed
/// with no back-off, as legacy keeps the manual one as the last resort and stashes the other.
#[tokio::test(start_paused = true)]
async fn an_exempt_timed_out_peer_still_ranks_in_its_round() {
    let r = router();
    let kinds = [ConnectionType::Manual, ConnectionType::OutboundFullRelay];
    let (p, _fars) = attached(&r, &kinds).await;
    stored(&r, &p[0], Some(1000), true);
    stored(&r, &p[1], None, false);
    assert!(!kicks(&r, &p[0], &[]), "kicked a waiting manual peer");
    r.core.disconnect(p[0].id(), Why::Processor("timed out"));
    assert!(!kicks(&r, &p[1], &[]), "kicked the unanswered one beside a better manual one");
    assert!(!r.shared.backoff.lock().contains_key(&addr_of(&r, &p[0])), "backed off");
}

/// BL-1195 item 3 (R-o5), configured-peer mode: a waiting manual connection timed out still ranks
/// in its round, so its worse round-mate judged later is closed for bad lag, not kept.
#[tokio::test(start_paused = true)]
async fn a_worse_configured_peer_is_closed_behind_a_better_timed_out_one() {
    let r = router();
    let (p, _fars) = attached(&r, &[ConnectionType::Manual, ConnectionType::Manual]).await;
    stored(&r, &p[0], Some(1000), true);
    stored(&r, &p[1], None, false);
    assert!(!kicks(&r, &p[0], &[]), "kicked a waiting manual peer");
    r.core.disconnect(p[0].id(), Why::Processor("timed out"));
    stored(&r, &p[1], Some(2000), false);
    r.shared.judge(&r.core);
    assert!(p[1].disconnect_requested(), "kept the worse one as the last resort");
    assert!(r.shared.backoff.lock().is_empty(), "backed off");
}

/// BL-1195 item 4 (R-o1's round-mate clause): a culprit kicked with its pong stored but not yet
/// judged still ranks in its round, so its unanswered round-mate timed out in the same pass,
/// before or after it, takes no back-off, as legacy's M joined or was the last resort.
#[tokio::test(start_paused = true)]
async fn a_kicked_stored_pong_still_ranks_in_its_round() {
    for ping in [5, 5000] {
        for x_first in [false, true] {
            let r = router();
            let kinds = [ConnectionType::OutboundFullRelay; 2];
            let (p, _fars) = attached(&r, &kinds).await;
            let (m, x) = (&p[0], &p[1]);
            stored(&r, m, Some(ping), false);
            stored(&r, x, None, false);
            if x_first {
                assert!(!kicks(&r, x, &[]), "{ping}: kicked one waiting on its round");
                r.core.disconnect(x.id(), Why::Processor("timed out"));
            }
            assert!(kicks(&r, m, &[]), "{ping}: R-o1's culprit was not kicked");
            r.core.disconnect(m.id(), Why::Processor("timed out"));
            if !x_first {
                assert!(!kicks(&r, x, &[m]), "{ping}: kicked beside a kicked stored pong");
            }
            r.shared.judge(&r.core);
            let at = addr_of(&r, x);
            assert!(!r.shared.backoff.lock().contains_key(&at), "{ping} {x_first}: backed off");
        }
    }
}

/// BL-1195 fold 1 (DEC-2956, MAJOR-1): a silent connection under a Budget block in every flow
/// tick keeps its pong deadline moving, yet keeps later rounds back only until
/// [`CONNECT_DEADLINE`] from its start, as legacy's round ends by then; they dial while it goes on.
#[tokio::test(start_paused = true)]
async fn a_silent_connection_under_per_tick_blocks_keeps_later_rounds_back_to_its_deadline() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, _clock) = dialling(&config);
    let at_u = known(&r, 1)[0];
    r.start().await;
    let u = admitted(&r, &d, at_u).await;
    let at_w = known(&r, 1)[0];
    let ends = r.shared.conns.lock()[&u.id()].opened + CONNECT_DEADLINE;
    let mut dialled = None;
    while dialled.is_none() && r.core.clock().steady() < ends + FILL_TICK * 2 {
        r.shared.ledger.block_all(BlockReason::Budget, r.core.clock().steady());
        r.shared.conns.lock().values_mut().for_each(|c| {
            c.blocks += 1;
            c.ping_blocked |= c.ping_ms.is_none();
        });
        tokio::time::sleep(Duration::from_millis(1)).await;
        r.shared.ledger.unblock_all(BlockReason::Budget, r.core.clock().steady());
        tokio::time::sleep(FLOW_TICK - Duration::from_millis(1)).await;
        dialled = (d.opens_of(at_w) > 0).then(|| r.core.clock().steady());
    }
    assert!(r.shared.conns.lock()[&u.id()].judge_at.is_some(), "the silent one was judged");
    assert!(dialled.is_none_or(|at| at >= ends), "a later round dialled before the deadline");
    assert!(dialled.is_some(), "no later round dialled past the deadline while the blocks went on");
    stopped(&r).await;
}

/// BL-1195 fold 1 (DEC-2956, MINOR-1): a culprit kicked with a spared stored pong, read across a
/// read-block, ranks first in its round, as `judge` keeps it, so its bad waiting round-mate is
/// closed for bad lag, not kept as the last resort.
#[tokio::test(start_paused = true)]
async fn a_kicked_spared_stored_pong_ranks_first_in_its_round() {
    let r = router();
    let kinds = [ConnectionType::OutboundFullRelay; 2];
    let (p, _fars) = attached(&r, &kinds).await;
    let (m, n) = (&p[0], &p[1]);
    stored(&r, m, Some(3000), false);
    r.shared.conns.lock().get_mut(&m.id()).expect("admitted").ping_blocked = true;
    stored(&r, n, Some(1500), true);
    let n_rank = {
        let c = &r.shared.conns.lock()[&n.id()];
        (1500, c.pong_us, c.judge_at)
    };
    assert!(kicks(&r, m, &[]), "R-o1's culprit was not kicked");
    r.core.disconnect(m.id(), Why::Processor("timed out"));
    let owed = r.shared.supervisor.lock().rounds[&1].owed.clone();
    assert!(!owed.is_empty(), "not owed in its round");
    assert!(owed.iter().all(|o| o.0 < n_rank), "ranked behind its bad round-mate");
    r.shared.judge(&r.core);
    assert!(n.disconnect_requested(), "kept the bad round-mate as the last resort");
}

/// BL-1195 fold 2 (DEC-2958): a pending swap whose replacement is silent under a Budget block in
/// every flow tick, with the set gone short during the swap, keeps later rounds back only until
/// [`CONNECT_DEADLINE`] from the replacement's start, as legacy's swap round ends by then.
#[tokio::test(start_paused = true)]
async fn a_pending_swap_with_a_silent_replacement_keeps_later_rounds_back_to_its_deadline() {
    let (r, d, _clock, [a, b], [at_a, at_b]) = full_pair().await;
    let at_c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let c = admitted(&r, &d, at_c).await;
    assert_eq!(r.shared.supervisor.lock().pending, Some((b.id(), c.id())), "no pending swap");
    for (at, peer) in [(at_a, &a), (at_b, &b)] {
        d.cue(at, Cue::Refuse(OpenError::AlreadyConnected));
        d.fars.lock()[&at].1.close();
        gone(&r, peer).await;
    }
    let ends = r.shared.conns.lock()[&c.id()].opened + CONNECT_DEADLINE;
    let opens = d.opened().len();
    let mut dialled = None;
    while dialled.is_none() && r.core.clock().steady() < ends + FILL_TICK * 2 {
        r.shared.ledger.block_all(BlockReason::Budget, r.core.clock().steady());
        r.shared.conns.lock().values_mut().for_each(|x| {
            x.blocks += 1;
            x.ping_blocked |= x.ping_ms.is_none();
        });
        tokio::time::sleep(Duration::from_millis(1)).await;
        r.shared.ledger.unblock_all(BlockReason::Budget, r.core.clock().steady());
        tokio::time::sleep(FLOW_TICK - Duration::from_millis(1)).await;
        dialled = (d.opened().len() > opens).then(|| r.core.clock().steady());
    }
    assert!(r.shared.conns.lock()[&c.id()].judge_at.is_some(), "the replacement was judged");
    assert!(r.shared.supervisor.lock().pending.is_some(), "the swap is no longer pending");
    assert!(dialled.is_none_or(|at| at >= ends), "a later round dialled before the deadline");
    assert!(dialled.is_some(), "no later round dialled past the deadline while the blocks went on");
    stopped(&r).await;
}

/// BL-1195 fold 3 (DEC-2966): with the set full, a pending swap whose replacement is silent under
/// a Budget block in every flow tick, and a wake during the swap round, `judge` delivers the wake
/// once [`CONNECT_DEADLINE`] from the replacement's start has passed, as a full set has no
/// [`FILL_TICK`] to start the next round.
#[tokio::test(start_paused = true)]
async fn a_full_sets_wake_during_a_pending_swap_is_delivered_at_the_replacements_deadline() {
    let (r, d, _clock, [a, b], _) = full_pair().await;
    let at_c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let c = admitted(&r, &d, at_c).await;
    assert_eq!(r.shared.supervisor.lock().pending, Some((b.id(), c.id())), "no pending swap");
    known(&r, 2);
    let ends = r.shared.conns.lock()[&c.id()].opened + CONNECT_DEADLINE;
    let opens = d.opened().len();
    let (mut dialled, mut woke) = (None, false);
    while dialled.is_none() && r.core.clock().steady() < ends + CONNECT_DEADLINE {
        r.shared.ledger.block_all(BlockReason::Budget, r.core.clock().steady());
        r.shared.conns.lock().values_mut().for_each(|x| {
            x.blocks += 1;
            x.ping_blocked |= x.ping_ms.is_none();
        });
        tokio::time::sleep(Duration::from_millis(1)).await;
        r.shared.ledger.unblock_all(BlockReason::Budget, r.core.clock().steady());
        if !woke && r.core.clock().steady() + Duration::from_secs(10) > ends {
            r.shared.lost.notify_one();
            woke = true;
        }
        tokio::time::sleep(FLOW_TICK - Duration::from_millis(1)).await;
        dialled = (d.opened().len() > opens).then(|| r.core.clock().steady());
    }
    assert!(r.shared.conns.lock()[&c.id()].judge_at.is_some(), "the replacement was judged");
    assert!(dialled.is_none_or(|at| at >= ends), "a round dialled before the deadline");
    assert!(dialled.is_some(), "the wake was not delivered past the deadline");
    stopped(&r).await;
}

/// With a connection open, untried addresses take a round's whole room and those turned away for
/// a bad lag wait, as legacy keeps a slot for them only when nothing is connected.
#[tokio::test(start_paused = true)]
async fn turned_away_addresses_wait_while_untried_ones_fill_the_round() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, clock) = dialling(&config);
    let at = known(&r, 1)[0];
    r.start().await;
    admitted(&r, &d, at).await;
    *d.otherwise.lock() = Cue::Stall;
    let turned_away = SocketAddr::from(([3, 8, 0, 1], 19899));
    r.shared.supervisor.lock().probed.insert(turned_away, u32::MAX);
    let untried = known(&r, 3);
    pong(&r, &d, &clock, at, 0).await;
    until(|| d.opened().len() == 4).await;
    let dialled: HashSet<_> = d.opened()[1..].iter().copied().collect();
    assert_eq!(dialled, untried.into_iter().collect());
    stopped(&r).await;
}

/// An address swapped out is not dialled for another swap within [`SWAP_BACK_AFTER`], as it would
/// only be swapped out again, and is dialled again after it.
#[tokio::test(start_paused = true)]
async fn a_swapped_out_address_is_not_swapped_back_in_for_ten_minutes() {
    let (r, d, clock, [a, b], [_, at_b]) = full_pair().await;
    let c = known(&r, 1)[0];
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    let replacement = admitted(&r, &d, c).await;
    pong(&r, &d, &clock, c, 0).await;
    gone(&r, &b).await;
    let first = tokio::time::Instant::from_std(swapped_at(&r).expect("swapped"));
    let opens = d.opens_of(at_b);
    for after in [SWAP_COOLDOWN + FILL_TICK, SWAP_BACK_AFTER - FILL_TICK * 5] {
        tokio::time::sleep_until(first + after).await;
        measure(&r, &replacement, 1_000_000).await;
        measure(&r, &replacement, 100_000).await;
        tokio::time::sleep(FILL_TICK * 2).await;
        assert_eq!(d.opens_of(at_b), opens, "dialled {after:?} after it was swapped out");
    }
    tokio::time::sleep_until(first + SWAP_BACK_AFTER + FILL_TICK).await;
    measure(&r, &replacement, 1_000_000).await;
    measure(&r, &replacement, 100_000).await;
    until(|| d.opens_of(at_b) == opens + 1).await;
    stopped(&r).await;
}

/// While our own link looks stalled nothing is swapped, and a wanted swap stays wanted: its
/// replacement is dialled once the link works again, as legacy's `repair_round`.
#[tokio::test(start_paused = true)]
async fn a_wanted_swap_waits_out_a_link_stall() {
    let (r, d, _clock, [a, b], _) = full_pair().await;
    let c = known(&r, 1)[0];
    let soon = r.core.clock().steady() + Duration::from_secs(20);
    r.shared.supervisor.lock().last_swap = soon.checked_sub(SWAP_COOLDOWN);
    measure(&r, &a, 1_000_000).await;
    measure(&r, &b, 100_000).await;
    until(|| r.shared.swap_wanted.load(Ordering::Relaxed)).await;
    r.shared.hooks.link_up.store(false, Ordering::Relaxed);
    let mut fars = [&a, &b].map(|p| {
        let at = p.addr().service.to_socket_addr().expect("an IP address");
        Far::new(&r, d.fars.lock()[&at].1.clone())
    });
    let sub = subscription(&r, MessageType::CfHeaders);
    for h in 1..=32 {
        let _ = sub.request(h, get_cfheaders(h), Priority::CfHeaders);
    }
    until(|| fars.iter_mut().all(|far| far.count("getcfheaders") > 0)).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(r.shared.link_looks_stalled(), "the stall went unnoticed");
    assert_eq!(d.opens_of(c), 0, "a replacement was dialled during a stall of our link");
    assert!(r.shared.swap_wanted.load(Ordering::Relaxed), "the wanted swap was forgotten");
    fars.iter().for_each(|far| far.msg(cfheaders(1)));
    // Each flow pass gets bytes: one without any looks like a stall of our link.
    for n in 0..64u64 {
        fars.iter().for_each(|far| far.send("ping", &n.to_le_bytes()));
        tokio::time::sleep(FLOW_TICK / 2).await;
    }
    assert_eq!(d.opens_of(c), 1, "the swap was not made once the link worked");
    drop(sub);
    stopped(&r).await;
}
