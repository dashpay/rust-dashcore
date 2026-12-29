use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::thread;
use std::time::Duration;

use dash_clock::SystemClock;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::GetHeadersMessage;
use dashcore::BlockHash;
use futures::FutureExt;
use parking_lot::Mutex;

use super::hub::{AsyncHub, Conn, ConnId, Inbound, SubCap, Subscription};
use super::ledger::{
    AttemptId, FailReason, PeerId, Priority, RequestError, RequestId, RequestLedger, ResponseCosts,
    RoutePeer, SendOutcome, TerminalFailure, MAX_SENDS,
};
use super::MessageType;
use crate::test_utils::test_socket_address;

#[derive(Clone)]
struct TestConn(u64);

impl Conn for TestConn {
    fn key(&self) -> ConnId {
        ConnId(self.0)
    }
}

type Hub = AsyncHub<RequestId, AttemptId, TerminalFailure, TestConn>;
type Sub = Subscription<RequestId, AttemptId, TerminalFailure, TestConn>;

struct Peer(PeerId);

impl RoutePeer for Peer {
    fn id(&self) -> PeerId {
        self.0
    }
    fn in_flight_bytes(&self) -> u64 {
        0
    }
    fn cap(&self) -> u64 {
        u64::MAX
    }
    fn serving_rate(&self) -> u64 {
        0
    }
    fn served(&self) -> u64 {
        0
    }
}

/// A ledger whose credits are a real hub's, and one subscription holding `requests` credits.
fn joint(requests: usize) -> (Arc<RequestLedger>, Arc<Hub>, Sub) {
    let hub = Arc::new(Hub::new());
    let sub = hub.subscribe(
        &[MessageType::Headers],
        SubCap {
            msgs: NonZeroUsize::MIN,
            bytes: NonZeroUsize::MIN,
            requests: NonZeroUsize::new(requests).unwrap(),
        },
    );
    let ledger = Arc::new(RequestLedger::new(Arc::new(SystemClock), hub.clone()));
    (ledger, hub, sub)
}

fn get_headers(n: u32) -> NetworkMessage {
    NetworkMessage::GetHeaders(GetHeadersMessage::new(
        vec![BlockHash::dummy(n)],
        BlockHash::dummy(0),
    ))
}

fn request(ledger: &RequestLedger, sub: &Sub, n: u32) -> Result<RequestId, RequestError> {
    ledger.request(sub.id(), 0, get_headers(n), Priority::Headers)
}

/// Everything queued for the subscription right now.
fn drain(sub: &mut Sub) -> Vec<Inbound<RequestId, AttemptId, TerminalFailure, TestConn>> {
    let mut items = Vec::new();
    while let Some(Some(item)) = sub.recv().now_or_never() {
        items.push(item);
    }
    items
}

fn markers(sub: &mut Sub) -> usize {
    let items = drain(sub);
    assert!(items.iter().all(|item| matches!(item, Inbound::CreditAvailable)));
    items.len()
}

/// The hub takes a credit or records the want in one step: a release racing that step waits
/// for it, then wakes the owner once.
#[test]
fn admission_no_credit_race_wakes_once() {
    let (ledger, hub, mut sub) = joint(1);
    let owner = sub.id();
    let held = request(&ledger, &sub, 1).unwrap();
    let window = Arc::new(Barrier::new(2));
    let (released, waited) = mpsc::channel();
    let waited = Mutex::new(waited);
    let (w, weak) = (window.clone(), Arc::downgrade(&hub));
    let locked = Arc::new(AtomicBool::new(false));
    let seen = locked.clone();
    hub.set_before_want(Some(Arc::new(move || {
        seen.store(weak.upgrade().is_some_and(|hub| hub.is_locked()), Ordering::SeqCst);
        w.wait();
        let _ = waited.lock().recv_timeout(Duration::from_millis(200));
    })));
    let releaser = {
        let ledger = ledger.clone();
        thread::spawn(move || {
            window.wait();
            let cancelled = ledger.cancel(held);
            let _ = released.send(());
            cancelled
        })
    };
    let requester = ledger.clone();
    let deferred =
        thread::spawn(move || requester.request(owner, 0, get_headers(2), Priority::Headers));
    assert_eq!(deferred.join().unwrap(), Err(RequestError::NoCredit));
    assert!(releaser.join().unwrap());
    hub.set_before_want(None);
    assert!(locked.load(Ordering::SeqCst), "the want was recorded outside the credit check's step");
    assert_eq!(markers(&mut sub), 1, "the release in the window woke the owner once");
    assert!(request(&ledger, &sub, 2).is_ok(), "the marker's retry is admitted");
}

#[test]
fn repeated_defer_release_one_marker_per_cycle() {
    let (ledger, _hub, mut sub) = joint(1);
    let mut held = request(&ledger, &sub, 0).unwrap();
    for n in 1..=5 {
        for _ in 0..3 {
            assert_eq!(request(&ledger, &sub, n), Err(RequestError::NoCredit));
        }
        assert!(ledger.cancel(held));
        assert_eq!(markers(&mut sub), 1, "cycle {n}");
        held = request(&ledger, &sub, n).unwrap();
    }
    assert!(ledger.cancel(held));
    assert_eq!(markers(&mut sub), 0, "no want, no marker");
}

#[test]
fn failure_returns_its_credit_on_recv() {
    let (ledger, _hub, mut sub) = joint(1);
    let failed = request(&ledger, &sub, 1).unwrap();
    let costs = ResponseCosts::new();
    for n in 0..MAX_SENDS {
        let peer = Peer(PeerId::for_test(test_socket_address(n), 0));
        let mut routes = ledger.route(&[peer], &costs);
        assert_eq!(routes.len(), 1);
        let (conn, attempt, _) = routes.remove(0);
        let reservation = ledger.attach(attempt, conn, Vec::new()).unwrap();
        assert_eq!(reservation.send_if_live(Duration::from_secs(10), |_, _| {}), SendOutcome::Sent);
        ledger.disconnected(conn);
    }
    assert!(ledger.is_empty());
    assert_eq!(request(&ledger, &sub, 2), Err(RequestError::NoCredit), "the failure holds it");
    let mut items = drain(&mut sub).into_iter();
    match items.next() {
        Some(Inbound::RequestFailed((failure, _))) => {
            assert_eq!(failure.id, failed);
            assert_eq!(failure.failed[0].1, FailReason::Disconnected);
        }
        _ => panic!("the failure is queued first"),
    }
    assert!(matches!(items.next(), Some(Inbound::CreditAvailable)), "its recv freed the credit");
    assert!(items.next().is_none());
    assert!(request(&ledger, &sub, 2).is_ok());
}

#[tokio::test]
async fn requester_clones_share_credit_until_the_last_half_drops() {
    use super::{NetworkManager, SubscriptionRequest};
    use crate::test_utils::MockNetworkManager;
    let network = MockNetworkManager::new();
    let sub =
        network.subscribe(&[MessageType::Headers], SubCap::for_kind(MessageType::Headers)).await;
    let first = sub.requester();
    let other = first.clone();
    let id = sub.send_request(get_headers(1)).expect("admitted");
    assert_eq!(other.request(0, get_headers(1), Priority::Headers), Ok(id));
    drop(sub);
    assert_eq!(network.capped_requests_in_play(), 1, "dropping the reader cancelled the request");
    drop(first);
    assert!(other.request(0, get_headers(2), Priority::Headers).is_ok());
    assert_eq!(network.capped_requests_in_play(), 2);
    drop(other);
    assert_eq!(network.capped_requests_in_play(), 0, "last half did not cancel");
}

#[test]
fn request_backoff_doubles_caps_and_resets_each_key() {
    use super::{backoff::RequestBackoff, RequestKey};
    let mut retry = RequestBackoff::default();
    let a = RequestKey::CFilters(1);
    let b = RequestKey::CFilters(2);
    for seconds in [1, 2, 4, 8, 16, 30, 30] {
        assert_eq!(retry.failed(a.clone()), Duration::from_secs(seconds));
    }
    assert_eq!(retry.failed(b.clone()), Duration::from_secs(1));
    retry.answered(&a);
    assert_eq!(retry.failed(a), Duration::from_secs(1));
    assert_eq!(retry.failed(b), Duration::from_secs(2));
}
