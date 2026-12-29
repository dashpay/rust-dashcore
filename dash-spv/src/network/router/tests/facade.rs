//! The network facade on the router (SB16 S5e): each `NetworkManager` method with the legacy
//! shape, `stop`, `start`, and `with_router` the only client constructor reaching the router.

use std::path::Path;

use super::send::{get_cfheaders, subscription};
use super::*;
use crate::error::NetworkError;

/// Before any connection there are no peers and no tip, and a broadcast fails. Router twin of
/// `reports_no_peers_and_no_tip_before_start` (manager.rs:2949).
#[tokio::test(start_paused = true)]
async fn reports_no_peers_and_no_tip_before_start() {
    let r = router();
    assert_eq!(NetworkManager::connected_count(&r).await, 0);
    assert!(NetworkManager::connected_peers(&r).await.is_empty());
    assert!(r.connected_peer_refs().await.is_empty());
    assert_eq!(r.tip(), 0);
    assert_eq!(r.disconnects(), 0);
    let refused = r.broadcast(NetworkMessage::MemPool).await;
    assert!(matches!(refused, Err(NetworkError::ConnectionFailed(_))), "{refused:?}");
}

/// D3, D17: a connection is open from its `initialize` until `finalize` takes it out, admitted
/// or not; it is counted, listed and its height is the tip from its handshake on, kept after it
/// leaves; its loss is
/// counted before the events that announce it reach `events()`. Router twins of
/// `a_connection_is_open_from_connect_until_its_reader_ends` (manager.rs:1961) and
/// `connected_peer_refs_list_only_admitted_connections` (manager.rs:1871).
#[tokio::test(start_paused = true)]
async fn facade_methods_keep_the_legacy_shapes() {
    let r = router();
    let mut events = r.events();
    let (w, sock) = ordinary(&r, IP2);
    let waiting = report(&r, &w);
    assert!(r.connection_open(&waiting), "open before its handshake");
    let (a, _fa) = handshaken(&r, IP, 100).await;
    let from = report(&r, &a);
    let addr = from.addr();
    assert!(r.connection_open(&from));
    assert_eq!(NetworkManager::connected_count(&r).await, 1, "only the admitted connection");
    assert_eq!(NetworkManager::connected_peers(&r).await, [addr]);
    assert_eq!(r.connected_peer_refs().await, std::slice::from_ref(&from));
    assert_eq!(r.tip(), 100);
    assert_eq!(events.try_recv().ok(), Some(NetworkEvent::PeerConnected(addr)));
    assert_eq!(events.try_recv().ok(), Some(updated(vec![addr], 100)));

    finalized(&r, &a).await;
    assert!(!r.connection_open(&from), "open after its finalize");
    assert_eq!(r.disconnects(), 1);
    assert_eq!(events.try_recv().ok(), Some(NetworkEvent::PeerDisconnected(addr)));
    assert_eq!(events.try_recv().ok(), Some(updated(vec![], 100)));
    assert_eq!(r.tip(), 100);
    assert!(r.connection_open(&waiting), "the waiting connection was closed");
    drop(sock);
}

/// K13, Q4 (a): the tip is the best height an admitted connection advertised, kept when it leaves,
/// when a lower one joins and across a stop, as legacy's `PeerSet::raise_best_tip`.
#[tokio::test(start_paused = true)]
async fn tip_never_falls() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 100).await;
    assert_eq!(r.tip(), 100);
    finalized(&r, &a).await;
    assert_eq!(r.tip(), 100, "the tip fell with no peer left");
    let (_b, _fb) = handshaken(&r, IP2, 50).await;
    assert_eq!(r.tip(), 100, "the tip fell to a lower peer's");
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert_eq!(r.tip(), 100, "the tip fell at the stop");
}

/// K2, Q4 (a): each `PeersUpdated` carries the best height any admitted connection advertised, as
/// legacy's: it does not fall when that peer leaves, nor once none is left.
#[tokio::test(start_paused = true)]
async fn peers_updated_height_never_falls() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 300).await;
    let (b, _fb) = handshaken(&r, IP2, 100).await;
    let (addr_a, addr_b) = (addr_of(&r, &a), addr_of(&r, &b));
    let last = |r: &SpvRouter| events(r).last().map(|(e, _)| e.clone());
    assert_eq!(last(&r), Some(updated(vec![addr_a, addr_b], 300)));
    finalized(&r, &a).await;
    assert_eq!(last(&r), Some(updated(vec![addr_b], 300)), "fell when the best peer left");
    finalized(&r, &b).await;
    assert_eq!(last(&r), Some(updated(vec![], 300)), "fell with no peer left");
}

/// The facade's `subscribe` is the router's own: its requests wake the drain, which routes them.
#[tokio::test(start_paused = true)]
async fn facade_subscription_requests_are_routed() {
    let r = router();
    let (_a, mut fa) = handshaken(&r, IP, 1).await;
    let sub = NetworkManager::subscribe(&r, &[MessageType::CfHeaders], {
        SubCap::for_kind(MessageType::CfHeaders)
    })
    .await;
    let start = tokio::time::Instant::now();
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    yielded(|| fa.count("getcfheaders") == 1).await;
    assert_eq!(fa.count("getcfheaders"), 1);
    assert_eq!(start.elapsed(), Duration::ZERO, "the request waited for the timer");
}

/// D15: `stop` disconnects every connection and returns once each is finalized, with the
/// requests in play, the keyless queue and every block forgotten and the drain ended; `start`
/// runs a drain again. Router twin of the legacy `stop` (manager.rs:441).
#[tokio::test(start_paused = true)]
async fn stop_finalizes_every_connection_clears_the_ledger_and_ends_the_drain() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| fa.count("getcfheaders") == 1).await;
    sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("free");
    r.shared.keyless.lock().push(NetworkMessage::MemPool);
    r.shared.ledger.block_all(BlockReason::Budget, r.core.clock().steady());

    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert!(a.disconnect_requested() && b.disconnect_requested(), "a connection was left");
    assert!(r.shared.conns.lock().is_empty(), "returned before every finalize");
    assert!(r.shared.ledger.is_empty(), "a request survived the stop");
    assert!(r.shared.keyless.lock().0.is_empty(), "the keyless queue survived the stop");
    assert!(r.drain.lock().is_none(), "the drain was left running");
    assert_eq!(r.disconnects(), 1);
    assert_eq!(r.shared.peer_tip.load(Ordering::Relaxed), 1, "the tip fell");
    let any = PeerId::synthetic(SocketAddr::from((IP, 1)));
    assert!(!r.shared.ledger.is_blocked(any), "the budget block survived");

    r.start().await;
    assert!(r.drain.lock().as_ref().is_some_and(|drain| !drain.is_finished()), "no drain");
    let (_c, mut fc) = handshaken(&r, IP, 1).await;
    sub.request(3, get_cfheaders(3), Priority::CfHeaders).expect("free");
    until(|| fc.count("getcfheaders") == 1).await;
}

/// `stop` waits for a `finalize` that dash-p2p runs later: a connection whose far end keeps its
/// socket open lingers before it is removed.
#[tokio::test(start_paused = true)]
async fn stop_waits_for_a_lingering_finalize() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let start = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert!(start.elapsed() > Duration::ZERO, "nothing lingered");
    assert!(r.peer_ref(&a).is_none() && r.shared.conns.lock().is_empty());
}

/// S5e neon r1 M-1: a request whose deadline passes while `stop` waits for its connection's
/// `finalize` backs nothing off, as legacy's `stop` clears its ledger and connected set before
/// it waits. The timer pass runs on whole seconds from the router's start.
#[tokio::test(start_paused = true)]
async fn stop_near_a_deadline_backs_nothing_off() {
    let start = tokio::time::Instant::now();
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let sub = subscription(&r, MessageType::CfHeaders);
    sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
    until(|| fa.count("getcfheaders") == 1).await;
    tokio::time::sleep_until(start + Duration::from_millis(10_950)).await;
    assert!(!a.disconnect_requested(), "kicked before its deadline");
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert!(start.elapsed() > Duration::from_secs(11), "finalized before the timer pass");
    assert!(r.shared.backoff.lock().is_empty(), "a stopping connection was backed off");
}

/// S5e neon r1 M-2: dash-p2p initializes a connection before it lists it. One listed after
/// `stop`'s scan is disconnected on a later scan, and `stop` returns with no `finalize` to wake
/// it. The router's entry stands in for the `initialize` that comes before the scan.
#[tokio::test(start_paused = true)]
async fn stop_disconnects_a_connection_listed_after_its_scan() {
    let r = router();
    let conn = Conn {
        id: PeerId::next(SocketAddr::from((IP, 19899))),
        our_services: ServiceFlags::NONE,
        book: Arc::new(CostLedger::new(r.shared.costs.clone())),
        gate: Arc::default(),
        closing: false,
        dialed: false,
        local_close: false,
        answered: false,
        timed_out: false,
        admitted: None,
        reserve: None,
        opened: r.core.clock().steady(),
        lag_ms: 0,
        cap: INITIAL_CAP_BYTES,
        serving: 0,
        served: 0,
        blocks: 0,
        ping_ms: None,
        pong_us: i64::MAX,
        judge_at: None,
        round: 0,
        ping_blocked: false,
    };
    r.shared.conns.lock().insert(0, conn);
    let stopping = tokio::time::timeout(Duration::from_secs(30), r.stop());
    let attaching = async {
        tokio::task::yield_now().await;
        assert!(r.session.try_lock().is_err(), "stop had not started");
        assert!(r.core.peers().is_empty(), "the scan could see a listed connection");
        assert!(r.shared.conns.lock().contains_key(&0), "the stand-in left before the attach");
        ordinary(&r, IP)
    };
    let (stopped, (peer, _theirs)) = tokio::join!(stopping, attaching);
    stopped.expect("stop waited for a wake that never came");
    assert_eq!(peer.id(), 0, "not the connection initialized before the scan");
    assert!(peer.disconnect_requested(), "a connection listed after the scan was left");
    assert!(r.shared.conns.lock().is_empty());
}

/// S5e neon r1 M-2: an interrupted core's sweep has ended, so no `finalize` comes; `stop`
/// returns rather than waiting for ever, having finalized the connection itself (C1).
#[tokio::test(start_paused = true)]
async fn stop_returns_once_the_core_is_interrupted() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 1).await;
    r.core.interrupt();
    let stopped = tokio::time::timeout(Duration::from_secs(600), r.stop()).await;
    stopped.expect("stop waited on an interrupted core");
    assert!(a.disconnect_requested(), "the connection was not disconnected");
    assert!(r.shared.conns.lock().is_empty(), "C1: the connection is still listed");
    assert!(r.drain.lock().is_none(), "the drain was left running");
}

/// The local messages `sub` gets until none comes for five seconds.
async fn local_messages(sub: &mut Subscription) -> Vec<NetworkMessage> {
    let mut got = Vec::new();
    while let Ok(next) = tokio::time::timeout(Duration::from_secs(5), sub.next()).await {
        let Some(next) = next else {
            break;
        };
        if let Ok(Inbound::Message {
            msg,
            ..
        }) = next
        {
            got.push((**msg).clone());
        }
    }
    got
}

/// S5e Opus r1 m-1: as legacy, `stop` keeps the local queue and the parked local delivery, and
/// the local block stays until the hub resumes the delivery, so the next drain takes nothing
/// from the queue meanwhile and the hub refuses, so drops, none of it. Every accepted local
/// message reaches the subscriber, in order (manager.rs `stop`, `dispatch_local`).
#[tokio::test(start_paused = true)]
async fn stop_keeps_every_accepted_local_message_in_order() {
    let r = router();
    let cap = SubCap {
        msgs: NonZeroUsize::MIN,
        ..SubCap::for_kind(MessageType::Inv)
    };
    let mut sub = subscribed(&r, &[MessageType::Inv], cap);
    for n in 1..=3 {
        assert!(r.dispatch_local(inv(n)));
    }
    until(|| r.shared.ledger.is_blocked(drain::local_id())).await;
    assert_eq!(r.shared.local.lock().len(), 1, "the third waits behind the parked second");
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    r.start().await;
    assert!(r.dispatch_local(inv(9)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(r.shared.local.lock().len(), 2, "the queue was taken while its delivery parked");
    let got = local_messages(&mut sub).await;
    assert_eq!(got, [inv(1), inv(2), inv(3), inv(9)], "an accepted local message was lost");
}

/// S5e Opus r1 m-1: a local message accepted just before a `stop` with no connection, which
/// ends the drain before it takes the message, is delivered after `start`, as legacy's.
#[tokio::test(start_paused = true)]
async fn local_message_accepted_just_before_stop_is_delivered_after_start() {
    let r = router();
    let mut sub = subscribed(&r, &[MessageType::Inv], SubCap::for_kind(MessageType::Inv));
    assert!(r.dispatch_local(inv(1)));
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert_eq!(r.shared.local.lock().len(), 1, "the stop dropped it, or the drain took it first");
    r.start().await;
    assert_eq!(local_messages(&mut sub).await, [inv(1)], "an accepted local message was lost");
}

/// S5e Opus r1 M-1: a `start` while a `stop` waits for a lingering `finalize` waits for it,
/// then runs a new drain, as legacy's `start` waits on its session lock.
#[tokio::test(start_paused = true)]
async fn start_during_stop_runs_a_drain_after_it() {
    let r = router();
    let (_a, _fa) = handshaken(&r, IP, 1).await;
    let order = Mutex::new(Vec::new());
    let stopping = async {
        r.stop().await;
        order.lock().push("stop");
    };
    let starting = async {
        tokio::task::yield_now().await;
        assert!(r.session.try_lock().is_err(), "start came after the stop");
        assert!(!r.shared.conns.lock().is_empty(), "the stop had nothing left to wait for");
        r.start().await;
        order.lock().push("start");
    };
    let both = async { tokio::join!(stopping, starting) };
    tokio::time::timeout(Duration::from_secs(600), both).await.expect("both returned");
    assert_eq!(*order.lock(), ["stop", "start"], "start returned during the stop");
    let drain = r.drain.lock();
    assert!(drain.as_ref().is_some_and(|d| !d.is_finished()), "no drain after both returned");
}

/// S5e Opus r1 n-2: a connection is no longer open once it is marked for disconnect, before
/// its `finalize`, as legacy's ends with its reader.
#[tokio::test(start_paused = true)]
async fn connection_is_not_open_once_marked_for_disconnect() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let from = report(&r, &a);
    assert!(r.connection_open(&from));
    r.core.disconnect(a.id(), Why::Processor("test"));
    assert!(r.shared.conns.lock().contains_key(&a.id()), "finalized at once");
    assert!(!r.connection_open(&from), "open once marked for disconnect");
}

/// S5e neon r1 n-2: `stop` runs one call at a time, as legacy's session lock: a second call
/// returns after the first, with the drain ended.
#[tokio::test(start_paused = true)]
async fn concurrent_stops_run_one_at_a_time() {
    let r = router();
    let order = Mutex::new(Vec::new());
    let stop = |n: u32| {
        let (r, order) = (&r, &order);
        async move {
            r.stop().await;
            order.lock().push((n, r.drain.lock().is_none()));
        }
    };
    tokio::join!(stop(1), stop(2));
    assert_eq!(*order.lock(), [(1, true), (2, true)], "the second stop did not wait");
}

/// In the crate's own sources outside `network::router`, only `with_router`, the `network`
/// re-export, the crate's example and the dashd suites' harness name the router's factory (M28,
/// DEC-3173 Q1 (b)).
#[test]
fn only_with_router_reaches_the_router() {
    fn sources(dir: &Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("a source file");
                found.push((path.display().to_string(), text));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    sources(&root.join("src"), &mut found);
    let router = root.join("src/network/router").display().to_string();
    let mut reaching: Vec<_> = found
        .iter()
        .filter(|(path, text)| !path.starts_with(&router) && text.contains("RouterDeps"))
        .map(|(path, _)| path.as_str())
        .collect();
    assert!(found.len() > 50, "the walk found {} files", found.len());
    reaching.sort_unstable();
    let named = [
        "src/client/lifecycle.rs",
        "src/lib.rs",
        "src/network/mod.rs",
        "src/test_utils/suite_net.rs",
    ]
    .map(|p| root.join(p));
    assert_eq!(reaching, named.iter().map(|p| p.display().to_string()).collect::<Vec<_>>());
}
