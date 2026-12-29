//! Configured peers (SB16 S6c): dialled as manual connections, the only dial targets, backed
//! off only after a failed dial, as legacy's configured peers; and the V1 retry and fallback.

use super::super::dial::{BACKOFF_ENTRIES, V1_FALLBACK};
use super::dial::{admitted, answer, connects, dial_fails, dialling, gone, known, v1, Cue, Double};
use super::*;
use crate::network::limits::{CONNECT_DEADLINE, FILL_TICK};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};

const PINNED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 19999);
const PINNED2: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 19999);

/// Regtest over V1 with `peers` configured.
fn pinned_config(peers: &[SocketAddr]) -> ClientConfig {
    let mut config = v1();
    config.peers = peers.to_vec();
    config
}

/// A started router dialling `peers` through a fresh double.
async fn pinned(peers: &[SocketAddr]) -> (SpvRouter, Arc<Double>, Arc<Shifted>) {
    let (r, d, clock) = dialling(&pinned_config(peers));
    r.start().await;
    (r, d, clock)
}

fn backed_off(r: &SpvRouter, at: SocketAddr) -> bool {
    r.shared.backoff.lock().contains_key(&at) || r.shared.dial_backoff.lock().contains_key(&at)
}

/// D3, Q2: a configured peer is a `Manual` connection to its address, and neither dialling it
/// nor admitting it or losing it puts it in AddrMan.
#[tokio::test(start_paused = true)]
async fn configured_peers_dial_as_manual_and_skip_addrman() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let peer = admitted(&r, &d, PINNED).await;
    let opened = d.opened.lock().clone();
    assert_eq!(opened.len(), 1);
    assert_eq!((opened[0].0, opened[0].1), (PINNED, ConnectionType::Manual));
    assert_eq!(peer.conn_type(), ConnectionType::Manual);
    assert_eq!(r.core.addrman().size(None, None), 0, "added at its handshake");
    finalized(&r, &peer).await;
    assert_eq!(r.core.addrman().size(None, None), 0, "added when it left");
}

/// D3, Q2: with configured peers, with or without the restriction, only they are dialled,
/// however many addresses AddrMan knows and slots are free.
#[tokio::test(start_paused = true)]
async fn configured_peers_are_the_only_dial_targets() {
    for restrict in [false, true] {
        let mut config = pinned_config(&[PINNED, PINNED2]);
        config.restrict_to_configured_peers = restrict;
        let (r, d, _clock) = dialling(&config);
        *d.otherwise.lock() = Cue::Stall;
        known(&r, 4);
        r.start().await;
        tokio::time::sleep(Duration::from_secs(70)).await;
        let opened: BTreeSet<_> = d.opened().into_iter().collect();
        assert_eq!(opened, [PINNED, PINNED2].into(), "restrict {restrict}");
    }
}

/// A configured IPv6 peer keeps its scope: two that differ only there are two peers, and each is
/// dialled with its own. `NetCore` connects to one of them at a time, as Core's duplicate check
/// leaves the scope out.
#[tokio::test(start_paused = true)]
async fn configured_ipv6_peers_keep_their_scope() {
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let peers = [2, 3].map(|scope| SocketAddr::V6(SocketAddrV6::new(ip, 19999, 0, scope)));
    let (r, d, _clock) = dialling(&pinned_config(&peers));
    assert_eq!(r.dial.pinned, peers);
    *d.otherwise.lock() = Cue::Stall;
    r.start().await;
    until(|| d.opened().len() == peers.len()).await;
    let opened: BTreeSet<_> = d.opened().into_iter().collect();
    assert_eq!(opened, peers.into());
}

/// D3: restricted to configured peers with none configured, nothing is dialled.
#[tokio::test(start_paused = true)]
async fn restrict_without_peers_dials_nothing() {
    let mut config = v1();
    config.restrict_to_configured_peers = true;
    let (r, d, _clock) = dialling(&config);
    known(&r, 4);
    r.start().await;
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(d.opened().is_empty(), "{:?}", d.opened());
}

/// Q1, R-j: a configured peer's failed dials back it off as legacy's `Ban::DialFailed`, 2 s
/// doubling to at most 60 s, and its handshake resets it.
#[tokio::test(start_paused = true)]
async fn pinned_dial_failure_backs_off_like_legacy() {
    let (r, d, _clock) = dialling(&pinned_config(&[PINNED]));
    d.cue(PINNED, Cue::Fail);
    r.start().await;
    let waits = [2, 4, 8, 16, 32, 60, 60];
    until(|| d.opened().len() == waits.len() + 1).await;
    let opened = d.opened.lock().clone();
    for (n, wait) in waits.into_iter().enumerate() {
        let gap = opened[n + 1].3 - opened[n].3;
        let wait = Duration::from_secs(wait);
        assert!(gap >= wait && gap < wait + FILL_TICK, "failure {}: {gap:?}", n + 1);
    }
    assert_eq!(dial_fails(&r, PINNED), Some(waits.len() as u32 + 1));
    d.cue(PINNED, Cue::Attach);
    admitted(&r, &d, PINNED).await;
    assert_eq!(dial_fails(&r, PINNED), None, "the handshake did not reset it");
}

/// S6c r1 m-1: a peer configured twice is dialled once a round, so its back-off steps once a
/// round, as legacy's rounds drop repeats.
#[tokio::test(start_paused = true)]
async fn repeated_configured_peer_backs_off_once_a_round() {
    let (r, d, _clock) = dialling(&pinned_config(&[PINNED, PINNED]));
    d.cue(PINNED, Cue::Fail);
    r.start().await;
    until(|| d.opens_of(PINNED) >= 3).await;
    let opened = d.opened.lock().clone();
    for (n, wait) in [2, 4].into_iter().enumerate() {
        let gap = opened[n + 1].3 - opened[n].3;
        let wait = Duration::from_secs(wait);
        assert!(gap >= wait && gap < wait + FILL_TICK, "round {}: {gap:?}", n + 1);
    }
}

/// Q1, R-j: a misbehaving configured peer is never discouraged or backed off. A report of a
/// kick kind leaves it connected; any other kind, or a timer kick, closes only that connection,
/// and the peer is dialled again at once.
#[tokio::test(start_paused = true)]
async fn misbehaving_pinned_peer_is_redialled_without_back_off() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let peer = admitted(&r, &d, PINNED).await;
    r.misbehaving(&report(&r, &peer), KICKS[0]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!peer.disconnect_requested(), "a kick kind closed it");
    let mut peer = peer;
    for n in 0..2 {
        let left = tokio::time::Instant::now();
        if n == 0 {
            r.misbehaving(&report(&r, &peer), OTHERS[0]);
        } else {
            r.shared.kick(&r.core, &peer, PINNED, "test");
        }
        gone(&r, &peer).await;
        assert!(!discouraged(&r, IP), "close {n}: discouraged");
        assert!(!backed_off(&r, PINNED), "close {n}: backed off");
        let old = peer.id();
        until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| p.id() != old)).await;
        peer = admitted(&r, &d, PINNED).await;
        let redialled = d.opened.lock().last().expect("a dial").3;
        assert!(redialled - left < FILL_TICK, "close {n}: redialled after {:?}", redialled - left);
    }
    assert_eq!(d.opens_of(PINNED), 3);
    assert_eq!(connects(&r), 3);
}

/// Q1, D13: however long a configured peer keeps failing, it is never suspended: it is dialled
/// again every 60 s at most, and connects once it answers.
#[tokio::test(start_paused = true)]
async fn pinned_peer_is_never_suspended() {
    let (r, d, _clock) = dialling(&pinned_config(&[PINNED]));
    d.cue(PINNED, Cue::Fail);
    r.start().await;
    until(|| d.opens_of(PINNED) == 12).await;
    let opened = d.opened.lock().clone();
    for (n, pair) in opened.windows(2).enumerate().skip(5) {
        let gap = pair[1].3 - pair[0].3;
        assert!(gap < Duration::from_secs(60) + FILL_TICK, "failure {}: {gap:?}", n + 1);
    }
    d.cue(PINNED, Cue::Attach);
    let peer = admitted(&r, &d, PINNED).await;
    assert!(!peer.disconnect_requested());
}

/// Regtest under `preference` with `peers` configured.
fn preferring(preference: TransportPreference, peers: &[SocketAddr]) -> ClientConfig {
    let mut config = pinned_config(peers);
    config.transport_preference = preference;
    config
}

/// Waits for a dial to `at` other than `old` and returns it once it sent a V1 header's worth,
/// with its far end.
async fn dialled(
    d: &Double,
    at: SocketAddr,
    old: Option<dash_p2p::PeerId>,
) -> (PeerHandle, MemSocket) {
    until(|| d.fars.lock().get(&at).is_some_and(|(p, _)| Some(p.id()) != old)).await;
    let (peer, sock) = d.fars.lock()[&at].clone();
    until(|| peer.send_bytes() >= 24).await;
    (peer, sock)
}

/// Each open of `at` as (connection type, V2).
fn opens(d: &Double, at: SocketAddr) -> Vec<(ConnectionType, bool)> {
    d.opened.lock().iter().filter(|o| o.0 == at).map(|o| (o.1, o.2)).collect()
}

/// R-k, Q5: under `V2Preferred`, a V2 dial its peer closed is opened once more over V1, with
/// the same target and type, exactly when S6a's accessor says so: a peer that sent any byte
/// first is not retried, and its close is a failed dial.
#[tokio::test(start_paused = true)]
async fn v1_retry_via_accessor() {
    for (addrman, answered) in [(false, false), (true, false), (false, true)] {
        let peers: &[SocketAddr] = if addrman {
            &[]
        } else {
            &[PINNED]
        };
        let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Preferred, peers));
        let at = if addrman {
            known(&r, 1)[0]
        } else {
            PINNED
        };
        let kind = if addrman {
            ConnectionType::OutboundFullRelay
        } else {
            ConnectionType::Manual
        };
        r.start().await;
        let (peer, sock) = dialled(&d, at, None).await;
        if answered {
            sock.inject(&[1; 10]);
            until(|| peer.recv_bytes() == 10).await;
        }
        assert_eq!(peer.should_reconnect_v1(), !answered);
        sock.close();
        gone(&r, &peer).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let want = if answered {
            vec![(kind, true)]
        } else {
            vec![(kind, true), (kind, false)]
        };
        assert_eq!(opens(&d, at), want, "addrman {addrman}, answered {answered}");
        assert_eq!(dial_fails(&r, at), answered.then_some(1));
        assert!(r.shared.v1_retries.lock().is_empty(), "a V1 retry is owed");
    }
}

/// R-k: under `V2Only` a silent V2 dial the peer closed is a failed dial and never retried
/// over V1, however often it fails.
#[tokio::test(start_paused = true)]
async fn v2_only_never_retries_v1() {
    let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Only, &[PINNED]));
    r.start().await;
    let mut old = None;
    for n in 1..=3 {
        let (peer, sock) = dialled(&d, PINNED, old).await;
        assert!(peer.should_reconnect_v1());
        sock.close();
        gone(&r, &peer).await;
        assert_eq!(dial_fails(&r, PINNED), Some(n));
        old = Some(peer.id());
    }
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(opens(&d, PINNED).iter().all(|(_, v2)| *v2), "{:?}", opens(&d, PINNED));
    assert!(r.core.take_reconnection().is_none());
}

/// D20: under `V1Only` every dial is V1, a close before the handshake is a failed dial, and
/// nothing is retried.
#[tokio::test(start_paused = true)]
async fn v1_only_never_dials_v2() {
    let (r, d, _clock) = dialling(&preferring(TransportPreference::V1Only, &[PINNED]));
    r.start().await;
    let mut old = None;
    for n in 1..=3 {
        let (peer, sock) = dialled(&d, PINNED, old).await;
        assert!(!peer.should_reconnect_v1());
        sock.close();
        gone(&r, &peer).await;
        assert_eq!(dial_fails(&r, PINNED), Some(n));
        old = Some(peer.id());
    }
    assert!(opens(&d, PINNED).iter().all(|(_, v2)| !*v2), "{:?}", opens(&d, PINNED));
}

/// Q7: an address that fell back to V1 is dialled over V1 first for a day, while another goes
/// V2 first; once the day runs out it goes V2 first again.
#[tokio::test(start_paused = true)]
async fn v1_fallback_is_remembered_for_its_address() {
    let config = preferring(TransportPreference::V2Preferred, &[PINNED, PINNED2]);
    let (r, d, clock) = dialling(&config);
    *d.otherwise.lock() = Cue::Stall;
    d.cue(PINNED, Cue::Attach);
    r.start().await;
    let (peer, sock) = dialled(&d, PINNED, None).await;
    sock.close();
    gone(&r, &peer).await;
    let (peer, sock) = dialled(&d, PINNED, Some(peer.id())).await;
    let far = Far::new(&r, sock);
    far.send("version", &version_payload(&r, 1));
    far.send("verack", &[]);
    until(|| r.connected_peers().contains(&PINNED)).await;
    finalized(&r, &peer).await;
    let (peer, _) = dialled(&d, PINNED, Some(peer.id())).await;
    let v2 = |at| opens(&d, at).into_iter().map(|(_, v2)| v2).collect::<Vec<_>>();
    assert_eq!(v2(PINNED), [true, false, false], "not remembered");
    assert!(!v2(PINNED2).is_empty(), "another address was not dialled");
    assert!(v2(PINNED2).iter().all(|v2| *v2), "remembered for another address");
    clock.ahead(24 * 60 * 60);
    finalized(&r, &peer).await;
    dialled(&d, PINNED, Some(peer.id())).await;
    assert_eq!(v2(PINNED), [true, false, false, true], "remembered past a day");
}

/// S6c r1 B-1: a dial woken while `finalize` is between its closing mark and its V1-retry entry
/// keeps waiting, then makes the retry inline and leaves none owed; its deadline landing there
/// instead fails the dial once, with no retry. The paused runtime cannot run the dial inside
/// that window, so a blocking task, which stops the paused clock advancing, reads there what the
/// woken dial reads, and ends it as its deadline. It waits at most 60 s in real time for
/// `finalize` to reach its pause (S6c r2 m-1).
#[tokio::test(start_paused = true)]
async fn dial_woken_inside_finalize_waits_for_its_v1_retry() {
    for expire in [false, true] {
        let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Preferred, &[PINNED]));
        r.start().await;
        let (peer, sock) = dialled(&d, PINNED, None).await;
        let pause = Arc::new(std::sync::Barrier::new(2));
        *r.shared.finalize_pause.lock() = Some(pause.clone());
        let (shared, core, closing) = (r.shared.clone(), r.core.clone(), peer.clone());
        let window = tokio::task::spawn_blocking(move || {
            let (reached, first) = (std::sync::mpsc::channel(), pause.clone());
            std::thread::spawn(move || reached.0.send(first.wait()));
            let bound = Duration::from_secs(60);
            reached.1.recv_timeout(bound).expect("finalize never reached its pause");
            *shared.finalize_pause.lock() = None;
            if expire {
                shared.dial_expired(&core, closing.id());
            }
            shared.settled.notify_waiters();
            let settled = shared.dial_settled(&closing);
            pause.wait();
            settled
        });
        sock.close();
        let settled = tokio::time::timeout(Duration::from_secs(60), window).await.expect("in time");
        assert!(!settled.expect("window"), "settled while finalize was closing it");
        let closed = tokio::time::Instant::now();
        let kind = ConnectionType::Manual;
        if expire {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(opens(&d, PINNED), [(kind, true)], "retried past its deadline");
            assert_eq!(dial_fails(&r, PINNED), Some(1));
        } else {
            until(|| d.opens_of(PINNED) == 2).await;
            assert_eq!(opens(&d, PINNED), [(kind, true), (kind, false)]);
            let waited = d.opened.lock()[1].3.saturating_duration_since(closed);
            assert!(waited < Duration::from_secs(1), "the V1 retry waited {waited:?}");
            assert_eq!(dial_fails(&r, PINNED), None);
        }
        assert!(r.shared.v1_retries.lock().is_empty(), "a V1 retry is owed");
        tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    }
}

/// R-k: the peer's close of a silent V2 dial is no failed dial: no back-off of either kind
/// while its V1 retry is open, and none once that retry is admitted.
#[tokio::test(start_paused = true)]
async fn v1_retry_is_not_a_dial_failure() {
    let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Preferred, &[PINNED]));
    r.start().await;
    let (peer, sock) = dialled(&d, PINNED, None).await;
    sock.close();
    gone(&r, &peer).await;
    let (retry, far) = dialled(&d, PINNED, Some(peer.id())).await;
    assert!(!r.shared.dial_backoff.lock().contains_key(&PINNED), "the V2 close backed it off");
    assert!(r.shared.backoff.lock().is_empty(), "kicked");
    let far = Far::new(&r, far);
    far.send("version", &version_payload(&r, 1));
    far.send("verack", &[]);
    until(|| r.connected_peers().contains(&PINNED)).await;
    assert_eq!(dial_fails(&r, PINNED), None);
    assert!(!retry.disconnect_requested());
}

/// DEC-2745 (4), D14: a failure gets one V1 retry, the router's: dash-p2p queues none, and a
/// V1 retry the peer closes too is a failed dial with no retry of its own.
#[tokio::test(start_paused = true)]
async fn one_v1_retry_and_dash_p2p_queues_none() {
    let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Preferred, &[PINNED]));
    r.start().await;
    let (peer, sock) = dialled(&d, PINNED, None).await;
    sock.close();
    gone(&r, &peer).await;
    let (retry, sock) = dialled(&d, PINNED, Some(peer.id())).await;
    sock.close();
    gone(&r, &retry).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(r.core.take_reconnection().is_none(), "dash-p2p queued a retry");
    let kind = ConnectionType::Manual;
    assert_eq!(opens(&d, PINNED), [(kind, true), (kind, false)], "not exactly one V1 retry");
    assert_eq!(dial_fails(&r, PINNED), Some(1));
}

/// DEC-2748 (A): dash-p2p's own close of a silent V2 dial well before its 20 s deadline, here
/// its inactivity rule after a node-clock step, with the peer's close following in the linger,
/// gets a V1 retry at once, inside the dial as legacy's connect makes it; that retry fails, and
/// the two are one failed dial with legacy's first back-off, which `stop` leaves as it is.
#[tokio::test(start_paused = true)]
async fn failed_v1_retry_is_one_dial_failure() {
    let (r, d, clock) = dialling(&preferring(TransportPreference::V2Preferred, &[]));
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let (peer, sock) = dialled(&d, a, None).await;
    let dialled_at = d.opened.lock()[0].3;
    d.cue(a, Cue::Fail);
    let closing = peer.clone();
    let answer = tokio::spawn(async move {
        until(|| closing.disconnect_requested()).await;
        sock.close();
    });
    clock.node.store(61, Ordering::Relaxed);
    answer.await.expect("answered");
    gone(&r, &peer).await;
    let left = tokio::time::Instant::now();
    assert!(peer.other_side_disconnected(), "the peer's close did not follow ours");
    until(|| d.opens_of(a) == 2).await;
    let opened = d.opened.lock().clone();
    assert!(opened[1].3 - dialled_at < CONNECT_DEADLINE, "not before the deadline");
    let kind = ConnectionType::OutboundFullRelay;
    assert_eq!(opens(&d, a), [(kind, true), (kind, false)]);
    let waited = opened[1].3.saturating_duration_since(left);
    assert!(waited < Duration::from_secs(1), "the V1 retry waited {waited:?}");
    assert!(r.shared.v1_retries.lock().is_empty(), "a V1 retry is still owed");
    let until_at = opened[1].3.into_std() + Duration::from_secs(2);
    let table = || r.shared.dial_backoff.lock().clone().into_iter().collect::<Vec<_>>();
    assert_eq!(table(), [(a, (1, until_at))]);
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    assert_eq!(table(), [(a, (1, until_at))], "stop counted it again");
}

/// S6c r1 M-2: a V2 dial and its V1 retry share one 20 s deadline, as legacy's connect: the
/// peer's close at 12 s and a retry still unadmitted at 20 s are one failed dial, at 20 s.
#[tokio::test(start_paused = true)]
async fn v1_retry_ends_at_its_dials_deadline() {
    let (r, d, _clock) = dialling(&preferring(TransportPreference::V2Preferred, &[PINNED]));
    r.start().await;
    let (peer, sock) = dialled(&d, PINNED, None).await;
    let dialled_at = d.opened.lock()[0].3;
    tokio::time::sleep_until(dialled_at + Duration::from_secs(12)).await;
    sock.close();
    gone(&r, &peer).await;
    let (retry, _far) = dialled(&d, PINNED, Some(peer.id())).await;
    assert_eq!(dial_fails(&r, PINNED), None, "the V2 close failed the dial");
    until(|| retry.disconnect_requested()).await;
    let closed = tokio::time::Instant::now() - dialled_at;
    let at_deadline = closed >= CONNECT_DEADLINE && closed < CONNECT_DEADLINE + FILL_TICK;
    assert!(at_deadline, "the retry was closed after {closed:?}");
    gone(&r, &retry).await;
    let kind = ConnectionType::Manual;
    assert_eq!(opens(&d, PINNED), [(kind, true), (kind, false)]);
    assert_eq!(dial_fails(&r, PINNED), Some(1));
}

/// Q7: the V1-fallback cache keeps at most `BACKOFF_ENTRIES`, evicting the oldest, and drops
/// entries a day old.
#[tokio::test(start_paused = true)]
async fn v1_fallback_cache_stays_bounded() {
    let r = router();
    let at = |n: usize| SocketAddr::from(([10, (n >> 8) as u8, n as u8, 1], 1));
    for n in 0..=BACKOFF_ENTRIES {
        r.shared.fell_back(at(n), r.core.clock().steady());
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    let table = r.shared.v1_fallback.lock().clone();
    assert_eq!(table.len(), BACKOFF_ENTRIES);
    assert!(!table.contains_key(&at(0)), "kept the oldest");
    tokio::time::advance(V1_FALLBACK).await;
    r.shared.fell_back(at(0), r.core.clock().steady());
    assert_eq!(r.shared.v1_fallback.lock().len(), 1, "kept entries a day old");
}

/// The `PinnedPeerFailing` reports sent so far.
fn failing(r: &SpvRouter) -> Vec<(SocketAddr, u32, String)> {
    let sent = r.shared.sent.lock();
    let reports = sent.iter().filter_map(|(event, _)| match event {
        NetworkEvent::PinnedPeerFailing {
            addr,
            failures,
            last,
        } => Some((*addr, *failures, last.clone())),
        _ => None,
    });
    reports.collect()
}

/// Closes the connection to `PINNED` the double opened after `old`, before its handshake or,
/// with `admit`, once admitted and sent a tagged request it leaves unanswered.
async fn close_unanswered(
    r: &SpvRouter,
    d: &Double,
    old: &mut Option<dash_p2p::PeerId>,
    admit: bool,
) {
    let previous = *old;
    until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| Some(p.id()) != previous)).await;
    let blocks = subscribed(r, &[MessageType::Block], SubCap::for_kind(MessageType::Block));
    let peer = if admit {
        let peer = admitted(r, d, PINNED).await;
        let request = NetworkMessage::GetData(vec![block(d.opens_of(PINNED) as u32)]);
        blocks.request(1, request, Priority::Blocks).expect("free");
        sent_on(r, &peer);
        peer
    } else {
        d.fars.lock()[&PINNED].0.clone()
    };
    finalized(r, &peer).await;
    *old = Some(peer.id());
}

/// C8, Q1, DEC-2760: a configured peer's failures in a row, failed dials, closes before its
/// admission or closes after it with a tagged request unanswered, are reported at the fifth and only then in the streak, with the last failure's
/// text; the peer keeps its legacy dial back-off and is dialled as before.
#[tokio::test(start_paused = true)]
async fn pinned_peer_failing_after_five_failures_once_per_streak() {
    let (r, d, _clock) = dialling(&pinned_config(&[PINNED]));
    d.cue(PINNED, Cue::Fail);
    r.start().await;
    until(|| d.opens_of(PINNED) == 4).await;
    assert!(failing(&r).is_empty(), "reported at four");
    until(|| d.opens_of(PINNED) == 8).await;
    let reports = failing(&r);
    assert_eq!(reports.len(), 1, "{reports:?}");
    let (addr, failures, last) = &reports[0];
    assert_eq!((*addr, *failures), (PINNED, 5));
    assert!(last.starts_with("Connect("), "{last}");
    assert_eq!(dial_fails(&r, PINNED), Some(8), "the report changed the back-off");
    for admit in [false, true] {
        let (r, d, _clock) = pinned(&[PINNED]).await;
        let mut old = None;
        for _ in 0..7 {
            close_unanswered(&r, &d, &mut old, admit).await;
        }
        let last = if admit {
            "closed with a request unanswered"
        } else {
            "closed before its admission"
        };
        assert_eq!(failing(&r), [(PINNED, 5, last.into())], "admit {admit}");
    }
}

/// C8: the first tagged response from a configured peer ends its streak, so the next report
/// takes five more failures.
#[tokio::test(start_paused = true)]
async fn pinned_failing_streak_resets_on_the_first_tagged_response() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let mut old = None;
    for _ in 0..4 {
        close_unanswered(&r, &d, &mut old, true).await;
    }
    until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| Some(p.id()) != old)).await;
    let peer = admitted(&r, &d, PINNED).await;
    let blocks = subscribed(&r, &[MessageType::Block], SubCap::for_kind(MessageType::Block));
    let owed = Block::dummy(1, Vec::new());
    let request = NetworkMessage::GetData(vec![Inventory::Block(owed.block_hash())]);
    blocks.request(1, request, Priority::Blocks).expect("free");
    sent_on(&r, &peer);
    let far = Far::new(&r, d.fars.lock()[&PINNED].1.clone());
    far.msg(NetworkMessage::Block(owed));
    until(|| r.shared.pinned.lock()[&PINNED] == 0).await;
    finalized(&r, &peer).await;
    old = Some(peer.id());
    for _ in 0..4 {
        close_unanswered(&r, &d, &mut old, true).await;
    }
    assert!(failing(&r).is_empty(), "the tagged response did not end the streak");
    close_unanswered(&r, &d, &mut old, true).await;
    assert_eq!(failing(&r).len(), 1);
}

/// C8: `start` begins a new streak for each configured peer.
#[tokio::test(start_paused = true)]
async fn pinned_failing_streak_resets_at_start() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    let mut old = d.fars.lock().get(&PINNED).map(|(peer, _)| peer.id());
    r.shared.pinned.lock().insert(PINNED, 4);
    r.start().await;
    for _ in 0..4 {
        close_unanswered(&r, &d, &mut old, true).await;
    }
    assert!(failing(&r).is_empty(), "start did not end the streak");
    close_unanswered(&r, &d, &mut old, true).await;
    assert_eq!(failing(&r).len(), 1);
}

/// S6c r1 M-1: the router's own closes are no failures of a configured peer. Four failed dials
/// and then `stop`, which cuts the fifth short and fails it in the dial back-off table as
/// legacy's shutdown (DEC-2748 (B)), report nothing; nor does a reserve closed five times.
#[tokio::test(start_paused = true)]
async fn stop_and_full_closes_report_no_pinned_peer_failing() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let mut old = None;
    for _ in 0..4 {
        close_unanswered(&r, &d, &mut old, false).await;
    }
    until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| Some(p.id()) != old)).await;
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    assert_eq!(dial_fails(&r, PINNED), Some(5), "stop did not fail the dial it cut short");
    assert!(failing(&r).is_empty(), "stop reported {:?}", failing(&r));
    let mut config = pinned_config(&[PINNED, PINNED2]);
    config.max_peers = 1;
    let (r, d, _clock) = dialling(&config);
    r.start().await;
    let mut old = (None, None);
    for _ in 0..5 {
        let fresh = |at, old: Option<dash_p2p::PeerId>| {
            d.fars.lock().get(&at).is_some_and(|(p, _)| Some(p.id()) != old)
        };
        until(|| fresh(PINNED, old.0) && fresh(PINNED2, old.1)).await;
        let kept = admitted(&r, &d, PINNED).await;
        let closed = answer(&r, &d, PINNED2, full()).await;
        gone(&r, &closed).await;
        finalized(&r, &kept).await;
        old = (Some(kept.id()), Some(closed.id()));
    }
    assert_eq!(connects(&r), 5);
    assert!(failing(&r).is_empty(), "{:?}", failing(&r));
}

/// DEC-2760: after its admission, a configured peer's close counts only with a tagged request
/// unanswered: five restarts of a peer never asked anything report nothing, and one close with a
/// request unanswered counts.
#[tokio::test(start_paused = true)]
async fn admitted_pinned_peer_counts_only_unanswered_requests() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let mut old = None;
    for _ in 0..5 {
        until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| Some(p.id()) != old)).await;
        let peer = admitted(&r, &d, PINNED).await;
        finalized(&r, &peer).await;
        old = Some(peer.id());
    }
    assert!(failing(&r).is_empty(), "{:?}", failing(&r));
    assert_eq!(r.shared.pinned.lock()[&PINNED], 0);
    close_unanswered(&r, &d, &mut old, true).await;
    assert_eq!(r.shared.pinned.lock()[&PINNED], 1, "the unanswered request did not count");
}

/// S6c r2 M-1, DEC-2763: an admitted configured peer asked for a block it never sends is kicked
/// by the timer pass at the request's timeout, the `getdata` ended there. Each kick is a failure
/// in a row, so five are reported once, and the kicks give it no back-off.
#[tokio::test(start_paused = true)]
async fn timeout_kicks_of_an_asked_pinned_peer_are_reported() {
    let (r, d, _clock) = pinned(&[PINNED]).await;
    let mut old = None;
    for n in 0..5 {
        until(|| d.fars.lock().get(&PINNED).is_some_and(|(p, _)| Some(p.id()) != old)).await;
        let peer = admitted(&r, &d, PINNED).await;
        let blocks = r.subscribe(&[MessageType::Block], SubCap::for_kind(MessageType::Block));
        let request = NetworkMessage::GetData(vec![block(n)]);
        blocks.request(1, request, Priority::Blocks).expect("free");
        until(|| peer.disconnect_requested()).await;
        gone(&r, &peer).await;
        old = Some(peer.id());
    }
    let last = "closed with a request unanswered".to_owned();
    assert_eq!(failing(&r), [(PINNED, 5, last)], "timeout kicks did not count");
    assert!(r.shared.backoff.lock().is_empty(), "a configured peer was backed off");
}
