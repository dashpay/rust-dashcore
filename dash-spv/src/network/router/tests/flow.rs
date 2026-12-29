//! The router's flow controller (SB16 S6d, C7, D8, D9): legacy's limiters over its connections,
//! each pass driven by the test.

use super::super::flow::Flow;
use super::*;
use crate::network::limiter::{PeerFlow, FLOW_TICK, SERVING_SAMPLE_TICKS};

/// Stops the drain's routes and timer passes, so nothing is kicked or sent behind the test.
fn manual(r: &SpvRouter) {
    r.shared.hooks.manual.store(true, Ordering::Relaxed);
}

fn conn_of(r: &SpvRouter, peer: &PeerHandle) -> (u64, u64) {
    let conns = r.shared.conns.lock();
    (conns[&peer.id()].cap, conns[&peer.id()].serving)
}

/// Charges `peer`'s book with `getcfilters` until at least `bytes` are in flight.
fn in_flight(r: &SpvRouter, peer: &PeerHandle, bytes: u64) {
    let book = book_of(r, peer);
    let request = NetworkMessage::GetCFilters(GetCFilters {
        filter_type: 0,
        start_height: 1,
        stop_hash: BlockHash::dummy(1),
    });
    while book.in_flight_bytes() < bytes {
        book.charge_untracked(&request);
    }
}

/// A limiter measured in a bulk download at `rate` bytes/s at its own cap, as legacy's
/// `measured_pair`.
pub(super) fn measured(rate: u64) -> PeerFlow {
    let mut flow = PeerFlow::new(0);
    let (mut bytes, per_tick) = (0, (rate as f64 * FLOW_TICK.as_secs_f64()) as u64);
    for _ in 0..SERVING_SAMPLE_TICKS * 10 {
        bytes += per_tick;
        flow.tick(bytes, flow.limiter.cap as u64, false, false);
    }
    assert!(flow.serving_rate() > 0, "a bandwidth bound peer is measured");
    flow
}

/// Two admitted connections and their far ends, whose limiters were measured, each with its cap
/// in flight, after a pass that listed them.
async fn measured_pair(r: &SpvRouter, flow: &mut Flow) -> [(PeerHandle, Far); 2] {
    let pair = [handshaken(r, IP, 1).await, handshaken(r, IP2, 1).await];
    flow.pass(&r.core, &r.shared);
    for (peer, _) in &pair {
        let limiter = &mut flow.peers.get_mut(&peer.id()).expect("listed").flow;
        *limiter = measured(1_000_000);
        in_flight(r, peer, limiter.limiter.cap as u64);
    }
    pair
}

fn samples(flow: &Flow, peer: &PeerHandle) -> u32 {
    flow.peers[&peer.id()].flow.serving_ticks
}

/// C7, router twin of `only_bandwidth_bound_service_condemns_a_peer` (manager.rs:2067): a
/// connection whose bytes keep coming at its cap gets a larger cap, and one with the same work in
/// flight and nothing arriving keeps the first.
#[tokio::test(start_paused = true)]
async fn bandwidth_bound_peer_gets_a_larger_cap() {
    let r = router();
    manual(&r);
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    in_flight(&r, &a, INITIAL_CAP_BYTES);
    in_flight(&r, &b, INITIAL_CAP_BYTES);
    let mut flow = Flow::default();
    // Served for the two seconds a cap covers, these make a cap above the first one.
    let bulk = vec![0; 128 * 1024];
    let served = bulk.len() as u128 * 2000 / FLOW_TICK.as_millis();
    assert!(served > INITIAL_CAP_BYTES.into());
    for _ in 0..40 {
        let before = a.recv_bytes();
        fa.send("bulk", &bulk);
        until(|| a.recv_bytes() >= before + bulk.len() as u64).await;
        flow.pass(&r.core, &r.shared);
    }
    let (cap, _) = conn_of(&r, &a);
    assert!(cap > INITIAL_CAP_BYTES, "a bandwidth bound peer kept {cap}");
    assert_eq!(conn_of(&r, &b), (INITIAL_CAP_BYTES, 0), "a silent peer's cap moved");
    let out = r.shared.outs(&r.core).into_iter().find(|out| out.peer.id() == a.id());
    assert_eq!(out.map(|out| out.cap()), Some(cap), "routing does not see the cap");
}

/// C7, D9, router twin of `blocked_ticks_take_no_serving_sample` (manager.rs:2104): passes in
/// which a connection is read-blocked take no serving sample, so its rate stays what it was. The
/// same passes unblocked decay it.
#[tokio::test(start_paused = true)]
async fn blocked_ticks_take_no_serving_sample() {
    let r = router();
    manual(&r);
    let mut flow = Flow::default();
    let [(a, _fa), (b, _fb)] = measured_pair(&r, &mut flow).await;
    let rate = flow.peers[&a.id()].flow.serving_rate();
    let sampled = samples(&flow, &a);
    r.shared.ledger.block(report(&r, &a).id(), BlockReason::Park, r.core.clock().steady());
    let (c, fc) = handshaken(&r, [9, 9, 9, 9], 1).await;
    for _ in 0..SERVING_SAMPLE_TICKS * 10 {
        let before = c.recv_bytes();
        fc.send("bulk", &[0; 8]);
        until(|| c.recv_bytes() > before).await;
        flow.pass(&r.core, &r.shared);
    }
    assert_eq!(conn_of(&r, &a).1, rate, "a blocked connection's rate moved");
    assert_eq!(samples(&flow, &a), sampled, "a blocked pass was sampled");
    assert!(conn_of(&r, &b).1 < rate / 4, "the control stall decays the rate");
}

/// C7, D9: a park that starts and ends between two passes, through the drain's delivery and the
/// hub's resume, still counts as blocked at the next pass, as legacy's wait counter does
/// (`waited_since`, manager.rs:1024).
#[tokio::test(start_paused = true)]
async fn a_park_between_ticks_counts_as_blocked() {
    let r = router();
    manual(&r);
    let mut flow = Flow::default();
    let [(a, fa), (b, fb)] = measured_pair(&r, &mut flow).await;
    let before = samples(&flow, &a);
    let received = b.recv_bytes();
    fb.send("bulk", &[0; 8]);
    until(|| b.recv_bytes() > received).await;
    flow.pass(&r.core, &r.shared);
    assert_eq!(samples(&flow, &a), before + 1, "an unblocked pass takes a sample");
    let cap = SubCap {
        msgs: NonZeroUsize::MIN,
        ..SubCap::for_kind(MessageType::Inv)
    };
    let mut sub = r.subscribe(&[MessageType::Inv], cap);
    fa.msg(inv(1));
    fa.msg(inv(2));
    let id = report(&r, &a).id();
    until(|| r.shared.ledger.is_blocked(id)).await;
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), sub.next()).await.expect("ready");
    }
    until(|| !r.shared.ledger.is_blocked(id)).await;
    let before = samples(&flow, &a);
    flow.pass(&r.core, &r.shared);
    assert_eq!(samples(&flow, &a), before, "a park between the passes was sampled");
}

/// Passes in which every connection owes bytes and none sends any are our own
/// link's silence, so the caps and rates stay, nobody is named slow, and the first byte ends it.
#[tokio::test(start_paused = true)]
async fn a_silent_link_moves_no_cap_and_names_nobody() {
    let r = router();
    manual(&r);
    let mut flow = Flow::default();
    let [(a, fa), (b, _fb)] = measured_pair(&r, &mut flow).await;
    flow.pass(&r.core, &r.shared);
    let before = [conn_of(&r, &a), conn_of(&r, &b)];
    let samples_before = [samples(&flow, &a), samples(&flow, &b)];
    for _ in 0..SERVING_SAMPLE_TICKS {
        flow.pass(&r.core, &r.shared);
    }
    assert!(r.shared.link_looks_stalled(), "the silence is not our link's");
    assert_eq!([conn_of(&r, &a), conn_of(&r, &b)], before, "a stall of our link moved a cap");
    assert_eq!([samples(&flow, &a), samples(&flow, &b)], samples_before, "sampled");
    let received = a.recv_bytes();
    fa.send("bulk", &[0; 1024]);
    until(|| a.recv_bytes() > received).await;
    flow.pass(&r.core, &r.shared);
    assert!(!r.shared.link_looks_stalled(), "a delivering link looks stalled");
    assert_eq!(samples(&flow, &b), samples_before[1] + 1, "judged once the link works");
}
