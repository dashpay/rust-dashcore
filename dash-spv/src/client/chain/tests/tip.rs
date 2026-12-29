//! The ordinary tip-diff producer (SB15 §2.6, A7p's tip-slot part, A8): the tip slot on a mock
//! clock over the real engine on the capture's chain, then through the owner on the mock network
//! as the header chain grows with no lock or query.

use crate::network::PeerRef;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use dash_clock::Clock;
use dash_mnlist::{Blame, CaptureRig, MasternodeListEngine, MnChain, MnReject, MnRequest, Mode};
use dash_primitives::BlockHash;
use dashcore::network::message::NetworkMessage;

use super::initial_sync::{diff, until, FROM_GENESIS};
use super::mn_open::{capture, captured, testnet_host_on};
use super::mn_owner::{apply as apply_input, at_gen, payload, read};
use super::pump::{
    apply, bad_proof, from_genesis, host_pump, lookup_rig, mined_rig, peer, platform,
    released_base, sends, Bench, StepClock, MINED, TIP,
};
use super::step::{bridged, PEER};
use super::*;
use crate::bridge::headers::block_hash_to_base;
use crate::client::chain::mn_owner::{spawn_owner, MnInput, MnOwner, MnPayload, MnReply};
use crate::client::chain::pump::log::{Entry, MnRequestLog, Outcome};
use crate::client::chain::pump::{KeyClass, MnNet, Pump, PumpOut, TipSlot, TipView, TIP_RESTART};
use crate::client::mn_status::MnStatus;
use crate::storage::store::Subscriber;
use crate::test_utils::MockNetworkManager;

fn tip_changed(rig: &mut CaptureRig) {
    let CaptureRig {
        engine,
        chain,
        config,
    } = rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
}

/// The rig's lists at [`TIP`], every request no capture answers failed, and its header tip at
/// `TIP + 1`: the tip diff from [`TIP`] is wanted, and nothing else.
fn next_rig() -> CaptureRig {
    let mut rig = CaptureRig::testnet(TIP);
    for r in rig.pump() {
        rig.fail(r.key());
    }
    rig.chain.set_tip(TIP + 1);
    tip_changed(&mut rig);
    assert_eq!(rig.engine.requests(), Vec::new());
    rig
}

fn tip_diff(rig: &CaptureRig, base: u32, target: u32) -> MnRequest {
    MnRequest::MnListDiff {
        base: Some(rig.chain.hash(base)),
        target: rig.chain.hash(target),
        target_height: target,
    }
}

/// A bench whose every reconcile reads the tip diff on the rig.
fn bench(rig: CaptureRig, peers: &[u8]) -> Bench {
    let mut b = Bench::new(rig, KeyClass::Engine, peers);
    b.tip = true;
    b
}

fn send(to: u8, req: &MnRequest) -> Vec<PumpOut> {
    vec![PumpOut::Send(peer(to), req.clone())]
}

fn slot_sent(b: &Bench) -> crate::client::chain::pump::Sent {
    match b.pump.slot() {
        TipSlot::InFlight(sent) => sent.clone(),
        slot => panic!("not in flight: {slot:?}"),
    }
}

fn exhausted(target: BlockHash, since: Instant, tried: &[u8], used: bool) -> TipSlot {
    TipSlot::Exhausted {
        target,
        since,
        tried: tried.iter().map(|n| peer(*n)).collect(),
        peer_restart_used: used,
    }
}

fn tip_entries(log: &MnRequestLog, outcome: Outcome) -> usize {
    log.entries().iter().filter(|e| e.kind == KeyClass::Tip && e.outcome == outcome).count()
}

/// [`next_rig`] on one peer, its tip diff's two rounds spent: `Exhausted`.
fn exhaust_on_one_peer() -> (Bench, MnRequest) {
    let rig = next_rig();
    let req = tip_diff(&rig, TIP, TIP + 1);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &req));
    assert!(b.after(60).is_empty(), "round 1 is spent");
    assert_eq!(b.after(30), send(1, &req));
    assert!(b.after(60).is_empty(), "no request_failed");
    let target = b.rig.chain.hash(TIP + 1);
    assert_eq!(b.pump.slot(), &exhausted(target, b.now, &[1], false));
    (b, req)
}

// ---- the tip slot -----------------------------------------------------------------------------

/// Every tip attempt fails for two rounds: the slot is `Exhausted`, the host is never asked for
/// `request_failed`, and nothing is resent until 60 s after; then the tip diff lands.
#[test]
fn every_tip_attempt_failing_exhausts_the_slot() {
    let (mut b, req) = exhaust_on_one_peer();
    assert_eq!(b.rig.engine.requests(), Vec::new(), "the engine requested nothing");
    let log = b.log();
    assert_eq!((log.count(Outcome::RoundSpent), log.count(Outcome::Failed)), (2, 0));
    assert_eq!(tip_entries(log, Outcome::Exhausted), 1);
    assert_eq!(b.pump.next_wake(), Some(b.now + TIP_RESTART));
    assert!(b.after(59).is_empty(), "nothing before the restart");
    assert_eq!(b.after(1), send(1, &req), "a fresh budget");
    let sent = slot_sent(&b);
    assert_eq!((sent.round, sent.attempts, sent.tried.len()), (0, 1, 0));
    let reply = payload(&b.rig, &req).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    let tip = b.rig.chain.active_tip().unwrap();
    assert!(b.rig.engine.has_authenticated_set(tip.id));
    assert!(b.outs().is_empty() && b.after(90).is_empty(), "nothing more is wanted");
    assert_eq!(tip_entries(b.log(), Outcome::Applied), 1);
}

/// A new header restarts an `Exhausted` slot at once, from the base `tip_diff_base` gives.
#[test]
fn a_new_header_restarts_an_exhausted_slot_at_once() {
    let (mut b, _) = exhaust_on_one_peer();
    b.after(10);
    b.rig.chain.set_tip(TIP + 2);
    tip_changed(&mut b.rig);
    assert_eq!(b.reconcile(), send(1, &tip_diff(&b.rig, TIP, TIP + 2)));
}

/// A newly connected peer not in the exhausted round's `tried` restarts the slot once per
/// exhaustion; a tried peer back is no new peer. The next restart is 60 s after `since`.
#[test]
fn a_new_peer_restarts_an_exhausted_slot_once_per_exhaustion() {
    let (mut b, req) = exhaust_on_one_peer();
    let target = b.rig.chain.hash(TIP + 1);
    b.pump.peers_updated(Vec::new(), b.now);
    b.pump.peers_updated(vec![peer(1)], b.now);
    assert!(b.outs().is_empty(), "a tried peer back is no new peer");
    b.pump.peers_updated(vec![peer(1), peer(2)], b.now);
    let outs = b.outs();
    assert!(matches!(&outs[..], [PumpOut::Send(_, r)] if *r == req), "{outs:?}");
    for _ in 0..20 {
        if matches!(b.pump.slot(), TipSlot::Exhausted { .. }) {
            break;
        }
        assert!(b.after(30).iter().all(|o| matches!(o, PumpOut::Send(_, r) if *r == req)));
    }
    assert_eq!(b.pump.slot(), &exhausted(target, b.now, &[1, 2], true));
    b.pump.peers_updated(vec![peer(1), peer(2), peer(3)], b.now);
    assert!(b.outs().is_empty(), "the new-peer restart of this exhaustion was used");
    assert!(b.after(59).is_empty());
    assert_eq!(sends(&b.after(1)).len(), 1, "60 s after since");
    assert_eq!(tip_entries(b.log(), Outcome::Exhausted), 2);
    assert_eq!(b.log().count(Outcome::Failed), 0);
}

/// While the engine's request for the tip exists, an `Exhausted` slot is `Idle` and wants
/// nothing; the engine's request is sent.
#[test]
fn while_the_engine_asks_for_the_tip_the_slot_is_idle() {
    let (mut b, req) = exhaust_on_one_peer();
    assert_eq!(b.want(vec![req.clone()]), send(1, &req));
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    assert_eq!(b.pump.inflight()[&req.key()].class, KeyClass::Engine);
}

/// An engine `MnListDiff(tip)` equal to the slot's request appears during the tip send: it takes
/// over the slot's `Sent`, peer, round and deadline kept, with no resend; its reply applies.
#[test]
fn an_engine_tip_request_takes_over_the_slots_sent() {
    let rig = mined_rig();
    let req = tip_diff(&rig, MINED - 1, MINED);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &req));
    let sent = slot_sent(&b);
    assert!(b.after(10).is_empty());
    let q = platform(&b.rig);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut b.rig;
    engine.fetch_lookup(q.llmq_type, &q.quorum_hash, q.height, chain, config).expect("asked");
    assert_eq!(b.rig.engine.requests(), vec![req.clone()], "the same request");
    assert!(b.reconcile().is_empty(), "no resend");
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    let engine = crate::client::chain::pump::Sent {
        class: KeyClass::Engine,
        ..sent
    };
    assert_eq!(b.pump.inflight()[&req.key()], engine);
    let reply = payload(&b.rig, &req).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.rig.engine.requests().is_empty() && b.pump.inflight().is_empty());
    assert_eq!(b.pump.slot(), &TipSlot::Idle, "the tip is held");
    let applied = b.log().entries().into_iter().filter(|e| e.outcome == Outcome::Applied);
    assert_eq!(applied.map(|e| e.kind).collect::<Vec<_>>(), vec![KeyClass::Engine]);
}

/// An engine request to the slot's target that is not equal cancels the slot's send: the
/// engine's is sent, and the slot's late reply is `Obsolete`, with no engine call.
#[test]
fn an_unequal_engine_request_cancels_the_slots_send() {
    let rig = mined_rig();
    let req = tip_diff(&rig, MINED - 1, MINED);
    let other = tip_diff(&rig, MINED - 2, MINED);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &req));
    assert_eq!(b.want(vec![other.clone()]), send(1, &other));
    assert_eq!(b.pump.slot(), &TipSlot::Idle, "the slot wants nothing");
    let late = payload(&b.rig, &req).expect("captured");
    let progress = b.rig.engine.progress();
    assert_eq!(b.reply(peer(1), &late), None);
    assert_eq!(b.rig.engine.progress(), progress, "no engine call");
    assert_eq!(b.log().count(Outcome::Obsolete), 1);
    assert_eq!(b.pump.inflight()[&other.key()].req, other);
    assert!(b.outs().is_empty(), "no penalty");
}

/// The engine's tip key, sent by the pump, spent its two rounds and ended by `request_failed`:
/// the tip still not held, the slot starts `Exhausted` at that moment.
fn failed_tip_key() -> Bench {
    let (rig, key) = lookup_rig();
    let mut b = bench(rig, &[1]);
    let req = b.request(key);
    assert_eq!(req, tip_diff(&b.rig, MINED - 1, MINED), "the engine asks for the tip");
    assert_eq!(b.reconcile(), send(1, &req));
    assert_eq!(b.pump.slot(), &TipSlot::Idle, "the engine's request owns the tip");
    assert!(b.after(60).is_empty());
    assert_eq!(b.after(30), send(1, &req));
    assert_eq!(b.after(60), vec![PumpOut::Failed(key)]);
    b.rig.fail(key);
    assert!(b.reconcile().is_empty());
    b
}

/// The engine key's `request_failed` with the tip not held starts the slot `Exhausted`; 60 s
/// later the slot sends the tip diff from `tip_diff_base`.
#[test]
fn a_failed_engine_tip_key_starts_the_slot_exhausted() {
    let mut b = failed_tip_key();
    let target = b.rig.chain.hash(MINED);
    assert_eq!(b.pump.slot(), &exhausted(target, b.now, &[1], false));
    assert_eq!(tip_entries(b.log(), Outcome::Exhausted), 1);
    assert!(b.after(59).is_empty());
    assert_eq!(b.after(1), send(1, &tip_diff(&b.rig, MINED - 1, MINED)));
}

/// DEC-2380: after the engine's tip key ended by `request_failed`, the restarted slot's send
/// lands after the tip moved on. The engine commits it as a fetch and keeps `last_diff`, so the
/// next send goes from `tip_diff_base`'s answer, the older list; the slot is `Idle` once the new
/// tip's list is held.
#[test]
fn a_fetch_below_the_new_tip_sends_the_next_diff_from_the_older_list() {
    let mut b = failed_tip_key();
    let req = tip_diff(&b.rig, MINED - 1, MINED);
    assert_eq!(b.after(60), send(1, &req));
    b.rig.chain.set_tip(MINED + 1);
    tip_changed(&mut b.rig);
    assert!(b.reconcile().is_empty(), "the send continues");
    assert_eq!(slot_sent(&b).req, req);
    let reply = payload(&b.rig, &req).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    let older = b.rig.chain.hash(MINED - 1);
    let base = b.rig.engine.tip_diff_base(&b.rig.chain).expect("the chain reads");
    assert_eq!(base, Some((MINED - 1, older)));
    let next = tip_diff(&b.rig, MINED - 1, MINED + 1);
    assert_eq!(b.outs(), send(1, &next), "one diff from the older list");
    let MnPayload::Diff(step) = diff(&b.rig, MINED + 1) else {
        unreachable!("a diff")
    };
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut b.rig;
    engine.apply_diff(&step, chain, config).expect("the new tip's list");
    assert!(b.reconcile().is_empty());
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    assert!(b.after(90).is_empty());
}

fn failed_tip_with_older_send() -> (Bench, MnRequest, MnRequest) {
    let rig = next_rig();
    let first = tip_diff(&rig, TIP, TIP + 1);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &first));
    b.rig.chain.set_tip(TIP + 2);
    tip_changed(&mut b.rig);
    let engine = tip_diff(&b.rig, TIP, TIP + 2);
    assert_eq!(b.want(vec![engine.clone()]), send(1, &engine));
    b.pump.engine_failed(engine.key());
    assert!(b.want(Vec::new()).is_empty());
    assert_eq!(slot_sent(&b).req, first, "the older send continues");
    (b, first, engine)
}

#[test]
fn a_second_engine_key_failing_keeps_the_tip_failure_until_the_older_reply() {
    let (mut b, first, _) = failed_tip_with_older_send();
    let other = tip_diff(&b.rig, TIP - 2, TIP - 1);
    assert_eq!(b.want(vec![other.clone()]), send(1, &other));
    b.pump.send_failed(other.key(), peer(1), b.now);
    assert!(b.outs().is_empty());
    assert_eq!(b.after(30), send(1, &other));
    b.pump.send_failed(other.key(), peer(1), b.now);
    assert_eq!(b.outs(), vec![PumpOut::Failed(other.key())]);
    b.pump.engine_failed(other.key());
    assert!(b.want(Vec::new()).is_empty());
    let reply = payload(&b.rig, &first).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.outs().is_empty(), "no tip send");
    let target = b.rig.chain.hash(TIP + 2);
    assert_eq!(b.pump.slot(), &exhausted(target, b.now, &[], false));
    assert_eq!(tip_entries(b.log(), Outcome::Exhausted), 1);
    assert!(b.after(59).is_empty());
    assert_eq!(b.after(1), send(1, &tip_diff(&b.rig, TIP + 1, TIP + 2)));
}

#[test]
fn a_tip_send_after_the_older_slot_exhausts_stays_in_flight() {
    let (mut b, first, tip) = failed_tip_with_older_send();
    assert!(b.after(60).is_empty());
    assert_eq!(b.after(30), send(1, &first));
    assert!(b.after(60).is_empty());
    let older = b.rig.chain.hash(TIP + 1);
    assert_eq!(b.pump.slot(), &exhausted(older, b.now, &[1], false));
    assert_eq!(tip_entries(b.log(), Outcome::Timeout), 2);
    assert!(b.after(59).is_empty());
    assert_eq!(b.after(1), send(1, &tip));
    let sent = b.pump.slot().clone();
    assert!(matches!(&sent, TipSlot::InFlight(s) if s.req == tip && s.peer == Some(peer(1))));
    tip_changed(&mut b.rig);
    assert!(b.reconcile().is_empty());
    assert_eq!(b.pump.slot(), &sent, "the restarted tip send continues");
    assert_eq!(tip_entries(b.log(), Outcome::Exhausted), 1);
}

// ---- no tip view ------------------------------------------------------------------------------

/// A slot reply accepted when the tip is not read (a retired pin, or a tip-read error other than
/// the store's): the slot is `Idle` and sends nothing, not even the diff just answered.
#[test]
fn a_slot_reply_accepted_with_no_tip_view_sends_nothing() {
    let rig = next_rig();
    let req = tip_diff(&rig, TIP, TIP + 1);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &req));
    b.tip = false;
    let reply = payload(&b.rig, &req).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.outs().is_empty(), "no resend");
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    assert!(b.after(90).is_empty());
    assert_eq!(tip_entries(b.log(), Outcome::Applied), 1);
}

/// With no tip view, an engine request equal to the slot's takes over its `Sent` with no resend:
/// the key is never in flight twice. Nothing new goes out from the slot.
#[test]
fn with_no_tip_view_an_engine_request_takes_over_the_slots_sent() {
    let rig = mined_rig();
    let req = tip_diff(&rig, MINED - 1, MINED);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &req));
    let sent = slot_sent(&b);
    b.tip = false;
    assert!(b.want(vec![req.clone()]).is_empty(), "no second send");
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    let engine = crate::client::chain::pump::Sent {
        class: KeyClass::Engine,
        ..sent
    };
    assert_eq!(b.pump.inflight()[&req.key()], engine);
    assert!(b.want(Vec::new()).is_empty(), "the slot sends nothing new");
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
}

// ---- penalties, the tip part ------------------------------------------------------------------

/// An honest correlated tip diff whose base retention released (`UnknownBase`): no penalty and
/// no attempt spent; it is re-sent from the new base at once.
#[test]
fn an_honest_tip_diff_from_a_released_base_is_resent_from_the_new_base() {
    let mut rig = CaptureRig::testnet(TIP);
    let req = released_base(&mut rig);
    let reply = payload(&rig, &req).expect("captured");
    let MnRequest::MnListDiff {
        target,
        target_height,
        ..
    } = req
    else {
        unreachable!("a diff")
    };
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    b.wanted = Some(Vec::new());
    let view = |want: &MnRequest| TipView {
        tip: target,
        want: Some(want.clone()),
        left: false,
    };
    b.view = Some(view(&req));
    assert_eq!(b.reconcile(), send(1, &req));
    let r = b.reply(peer(1), &reply).expect("correlated");
    assert!(matches!(&r, Err(e @ MnReject::UnknownBase(_)) if e.blame() == Blame::Local));
    let sent = slot_sent(&b);
    assert_eq!((sent.peer, sent.tried.len(), sent.round), (None, 0, 0), "no attempt spent");
    assert!(b.outs().is_empty(), "no penalty");
    let rebased = MnRequest::MnListDiff {
        base: None,
        target,
        target_height,
    };
    b.view = Some(view(&rebased));
    let outs = b.reconcile();
    assert!(matches!(&outs[..], [PumpOut::Send(_, r)] if *r == rebased), "{outs:?}");
    assert_eq!(tip_entries(b.log(), Outcome::Local), 1);
    assert_eq!(b.log().count(Outcome::Payload), 0);
}

/// A bad coinbase proof on a tip diff is banned through the one choke point, and the tip diff
/// goes to the next peer.
#[tokio::test]
async fn a_bad_coinbase_proof_on_a_tip_diff_is_banned_through_the_choke_point() {
    let rig = CaptureRig::testnet(TIP);
    let (req, d) = from_genesis(&rig);
    let (mut hp, network) = host_pump(2, KeyClass::Engine).await;
    let view = TipView {
        tip: d.block_hash(),
        want: Some(req.clone()),
        left: false,
    };
    hp.pump.reconcile_tip(Vec::new(), Some(view.clone()), hp.now());
    assert!(hp.flush().await.is_empty());
    let bad = bad_proof(&d, &rig);
    let c = hp.pump.correlate(peer(1), &bad, &rig.chain, &rig.config).unwrap().expect("correlated");
    let mut engine = MasternodeListEngine::new(Mode::Client);
    let r = apply(&mut engine, &bad, &rig.chain, &rig.config).expect_err("refused");
    assert!(matches!(r, MnReject::CbTxProof(_)), "{r:?}");
    let now = hp.now();
    hp.pump.outcome(&c, peer(1), Err(&r), now);
    hp.pump.reconcile_tip(Vec::new(), Some(view), now);
    assert!(hp.flush().await.is_empty());
    assert_eq!(
        network.reported_connections(),
        [(peer(1).conn(), crate::network::Misbehaviour::InvalidMnListDiff)]
    );
    let sent = network.sent_on_messages();
    assert_eq!(sent.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), vec![peer(1), peer(2)]);
    assert_eq!(tip_entries(&hp.pump.log, Outcome::Payload), 1);
}

// ---- the tip moving ---------------------------------------------------------------------------

/// A send whose target stays on the active chain continues; its reply moves `last_diff`, and the
/// next diff goes from it to the newest tip.
#[test]
fn a_send_whose_target_stays_on_the_active_chain_continues_and_coalesces() {
    let rig = next_rig();
    let first = tip_diff(&rig, TIP, TIP + 1);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &first));
    b.rig.chain.set_tip(TIP + 2);
    tip_changed(&mut b.rig);
    assert!(b.reconcile().is_empty(), "the send continues");
    assert_eq!(slot_sent(&b).req, first);
    let reply = payload(&b.rig, &first).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    let next = tip_diff(&b.rig, TIP + 1, TIP + 2);
    assert_eq!(b.outs(), send(1, &next));
    let reply = payload(&b.rig, &next).expect("captured");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert_eq!(b.pump.slot(), &TipSlot::Idle);
    assert!(b.outs().is_empty());
}

/// A target that left the active chain is cancelled as obsolete with no penalty: its late reply
/// calls no engine.
#[test]
fn a_target_that_left_the_active_chain_is_cancelled_as_obsolete() {
    let rig = next_rig();
    let first = tip_diff(&rig, TIP, TIP + 1);
    let mut b = bench(rig, &[1]);
    assert_eq!(b.reconcile(), send(1, &first));
    let lowered = CaptureRig::testnet(TIP).chain;
    b.reconcile_on(Some(&lowered));
    assert!(b.outs().is_empty());
    assert_eq!(b.pump.slot(), &TipSlot::Idle, "cancelled");
    let late = payload(&b.rig, &first).expect("captured");
    let progress = b.rig.engine.progress();
    assert_eq!(b.reply_on(peer(1), &late, Some(&lowered)), None);
    assert_eq!(b.rig.engine.progress(), progress, "no engine call");
    assert_eq!(b.log().count(Outcome::Obsolete), 1);
    assert!(b.outs().is_empty(), "no penalty");
}

/// Below `DIP0003Height` no list exists: nothing is wanted.
#[test]
fn no_tip_diff_is_wanted_below_dip3() {
    let rig = next_rig();
    let dip3 = rig.config.dip3_height();
    assert!(dip3 > 0 && dip3 < TIP);
    let b = bench(rig, &[1]);
    let view = b.pump.tip_view(&b.rig.engine, &b.rig.chain, &b.rig.config).unwrap();
    assert_eq!(view.want, Some(tip_diff(&b.rig, TIP, TIP + 1)));
    let mut params = (*b.rig.config.params()).clone();
    params.consensus.dip0003_height = (TIP + 2).into();
    let above = dash_mnlist::LlmqConfig::new(Arc::new(params)).expect("in the domain");
    assert_eq!(above.dip3_height(), TIP + 2);
    let view = b.pump.tip_view(&b.rig.engine, &b.rig.chain, &above).unwrap();
    assert_eq!(view.want, None);
}

// ---- through the owner: no stimulus -----------------------------------------------------------

/// An Established testnet host at `tip` whose store holds no masternode rows and no locator,
/// and its owner with a pump on mock peers.
struct Grow {
    _dir: tempfile::TempDir,
    host: SpvChainHost,
    h: Mem,
    owner: MnOwner,
    network: Arc<MockNetworkManager>,
    log: MnRequestLog,
    oracle: CaptureRig,
    /// The capture's blocks the host's chain may reach.
    engine_tip: Vec<BlockHash>,
}

async fn grow(tip: u32) -> Grow {
    grow_with(tip, 1, &[24]).await
}

/// [`grow`] on `peers` mock peers, with a pack at the capture's floor + each of `offsets`.
async fn grow_with(tip: u32, peers: u32, offsets: &[u32]) -> Grow {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, setup) = testnet_host_on(&h, tip, false, offsets).await;
    assert_eq!(meta(&h).anchor_state, AnchorState::Established);
    assert_eq!(h.locator(Subscriber::Masternodes).unwrap(), None, "no MN locator");
    let network = Arc::new(MockNetworkManager::new());
    network.set_connected(peers);
    let log = MnRequestLog::default();
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::new(StepClock::default()) as Arc<dyn Clock>,
        log: log.clone(),
        tie: Some(0),
    };
    let owner = spawn_owner(
        h.clone(),
        host.source(),
        host.subscribe(SubKind::Masternodes),
        Arc::clone(&setup.llmq),
        Arc::clone(&setup.fail),
        Phase::Established,
        None,
        Some(net),
    );
    host.start_subscribers().await.unwrap();
    at_gen(&owner, 1).await;
    read(&owner, |_| ()).await;
    Grow {
        _dir: dir,
        host,
        h,
        owner,
        network,
        log,
        oracle: super::mn_owner::oracle(),
        engine_tip: (FROM_GENESIS..=FROM_GENESIS + 20).map(|h| captured(h).hash()).collect(),
    }
}

impl Grow {
    /// The `getmnlistd`s sent, as (peer, base, target).
    async fn asked(&self) -> Vec<(PeerRef, BlockHash, BlockHash)> {
        let sent = self.network.sent_on_messages();
        sent.into_iter()
            .filter_map(|(p, m)| match m {
                NetworkMessage::GetMnListD(g) => Some((
                    p,
                    block_hash_to_base(&g.base_block_hash),
                    block_hash_to_base(&g.block_hash),
                )),
                _ => None,
            })
            .collect()
    }

    /// The tip diffs sent, as (peer, base, target): those to a block the host's chain holds at
    /// its height, from that block's parent or a null base.
    async fn tip_asked(&self) -> Vec<(PeerRef, BlockHash, BlockHash)> {
        let asked = self.asked().await;
        asked.into_iter().filter(|(_, _, target)| self.engine_tip.contains(target)).collect()
    }

    /// Core's diff to `height` from the one peer, then the list published at `height`; then
    /// every request the engine made besides is failed, as the pump does after its rounds, so
    /// none holds the peer's capacity.
    async fn answer(&self, height: u32) {
        let reply = MnInput::Reply(MnReply {
            peer: peer(1),
            payload: diff(&self.oracle, height),
        });
        self.owner.inputs.send(reply).await.unwrap();
        read(&self.owner, |_| ()).await;
        let status = self.owner.handle.status.clone();
        until(|| status.borrow().snapshot.list.as_ref().is_some_and(|l| l.height == height)).await;
        for r in read(&self.owner, |e| e.requests()).await {
            apply_input(&self.owner, MnPayload::Failed(r.key()))
                .await
                .0
                .expect("a failure applies");
        }
        assert_eq!(read(&self.owner, |e| e.requests()).await, Vec::new());
    }

    /// The capture's header at `height` accepted, then its notice handled by the owner.
    async fn header(&self, height: u32) {
        let reply = self.host.handle().headers(PEER, bridged(&[captured(height)])).await.unwrap();
        assert_eq!((reply.stop, reply.refused), (None, None));
        let status = self.owner.handle.status.clone();
        until(|| status.borrow().snapshot.tip.is_some_and(|t| t.height == height)).await;
        read(&self.owner, |_| ()).await;
    }
}

fn zero() -> BlockHash {
    BlockHash::from([0; 32])
}

/// After an Established reopen with no MN locator, the producer's first request is the
/// whole-list tip diff, and the owner advances through it.
#[tokio::test]
async fn an_established_reopen_with_no_mn_locator_advances_through_the_tip_diff() {
    let g = grow(FROM_GENESIS).await;
    let tip = captured(FROM_GENESIS).hash();
    assert_eq!(g.asked().await, vec![(peer(1), zero(), tip)], "the whole list, first");
    g.answer(FROM_GENESIS).await;
    assert!(g.h.locator(Subscriber::Masternodes).unwrap().is_some(), "committed");
    let pump = |p: &Pump| p.slot().clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let read_pump = move |p: &Pump| {
        let _ = tx.send(pump(p));
    };
    g.owner.inputs.send(MnInput::ReadPump(Box::new(read_pump))).await.unwrap();
    assert_eq!(rx.await.unwrap(), TipSlot::Idle);
    assert_eq!(g.tip_asked().await.len(), 1);
}

/// A8: Established with an empty domain, the chain grows with no lock or query, and the status
/// list follows the tip, one tip diff per header; the request counts are stamped by phase.
#[tokio::test]
async fn tip_diffs_advance_without_stimulus() {
    const GROWN: u32 = 6;
    let g = grow(FROM_GENESIS).await;
    g.answer(FROM_GENESIS).await;
    for height in FROM_GENESIS + 1..=FROM_GENESIS + GROWN {
        g.header(height).await;
        let last = g.tip_asked().await.last().cloned();
        let (base, target) = (captured(height - 1).hash(), captured(height).hash());
        assert_eq!(last, Some((peer(1), base, target)), "{height}");
        g.answer(height).await;
    }
    let entries = g.log.entries();
    let tip: Vec<&Entry> = entries.iter().filter(|e| e.kind == KeyClass::Tip).collect();
    assert_eq!(tip.len(), GROWN as usize + 1, "{entries:?}");
    assert!(tip.iter().all(|e| e.outcome == Outcome::Applied));
    let heights: Vec<_> = tip.iter().filter_map(|e| e.target_height).collect();
    assert_eq!(heights, (FROM_GENESIS..=FROM_GENESIS + GROWN).collect::<Vec<_>>());
    let by_phase = |kind| entries.iter().filter(|e| e.kind == kind).count();
    assert_eq!((by_phase(KeyClass::Coverage), by_phase(KeyClass::Engine)), (0, 0), "{entries:?}");
    assert_eq!(g.tip_asked().await.len(), GROWN as usize + 1);
}

/// Each status the owner sent from the `from`th on, as (gen, tip_seq, owed, list height).
fn sent(owner: &MnOwner, from: usize) -> Vec<(u64, u64, usize, Option<u32>)> {
    let brief =
        |s: &MnStatus| (s.gen, s.tip_seq, s.owed, s.snapshot.list.as_ref().map(|l| l.height));
    owner.probe.statuses.lock()[from..].iter().map(brief).collect()
}

/// BL-1137: an Established owner with no list opens on a tip above DIP0003 that owes the
/// whole-list diff, and no status it sends shows that tip with nothing owed.
#[tokio::test]
async fn a_tip_that_owes_a_diff_is_never_published_with_nothing_owed() {
    let g = grow(FROM_GENESIS).await;
    assert!(g.oracle.config.dip3_height() <= FROM_GENESIS);
    assert_eq!(g.asked().await.len(), 1, "the whole-list diff is owed");
    let tip_seq = g.owner.handle.status.borrow().tip_seq;
    assert_ne!(tip_seq, 0, "the owner moved to its pin's tip");
    let sent = sent(&g.owner, 0);
    assert!(sent.iter().any(|&(_, seq, ..)| seq == tip_seq), "{sent:?}");
    assert!(
        sent.iter().all(|&(_, seq, owed, list)| list.is_none() && (seq != tip_seq || owed > 0)),
        "{sent:?}"
    );
    assert_eq!(g.owner.handle.status.borrow().owed, 1);
}

/// BL-1137: a correlated reply that leaves requests owed sends one status, after its outcome:
/// the list it applied beside what the owner owes after it, never the owed from before.
#[tokio::test]
async fn a_correlated_reply_publishes_once_after_its_outcome() {
    let g = grow(FROM_GENESIS).await;
    let before = g.owner.handle.status.borrow().owed;
    let from = g.owner.probe.statuses.lock().len();
    let reply = MnInput::Reply(MnReply {
        peer: peer(1),
        payload: diff(&g.oracle, FROM_GENESIS),
    });
    g.owner.inputs.send(reply).await.unwrap();
    let owed = read(&g.owner, |e| e.requests().len()).await;
    assert!(
        owed > 0 && owed != before,
        "the outcome leaves other requests owed: {before} -> {owed}"
    );
    let sent = sent(&g.owner, from);
    let status = g.owner.handle.status.borrow().clone();
    assert_eq!(sent, vec![(status.gen, status.tip_seq, owed, Some(FROM_GENESIS))]);
}

/// Reads the owner's pump between two inputs.
async fn read_pump<T: Send + 'static>(
    owner: &MnOwner,
    read: impl FnOnce(&Pump) -> T + Send + 'static,
) -> T {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let read = move |p: &Pump| {
        let _ = tx.send(read(p));
    };
    owner.inputs.send(MnInput::ReadPump(Box::new(read))).await.unwrap();
    rx.await.unwrap()
}

/// BL-1137: a correlated reply the engine refuses, a bad coinbase proof from peer 1, settles
/// after its outcome: the refusal bans peer 1, the reconcile after it sends the tip diff to peer
/// 2 within the same input, and the status reads what is owed then.
#[tokio::test]
async fn a_refused_reply_settles_after_its_outcome() {
    let g = grow_with(FROM_GENESIS, 2, &[24]).await;
    let tip = captured(FROM_GENESIS).hash();
    assert_eq!(g.asked().await, vec![(peer(1), zero(), tip)]);
    let from = g.owner.probe.statuses.lock().len();
    let MnPayload::Diff(d) = diff(&g.oracle, FROM_GENESIS) else {
        unreachable!("a diff")
    };
    let reply = MnInput::Reply(MnReply {
        peer: peer(1),
        payload: bad_proof(&d, &g.oracle),
    });
    g.owner.inputs.send(reply).await.unwrap();
    let (slot, tip_owed) = read_pump(&g.owner, |p| (p.slot().clone(), p.tip_owed())).await;
    let requests = read(&g.owner, |e| e.requests().len()).await;
    assert!(matches!(&slot, TipSlot::InFlight(s) if s.peer == Some(peer(2))), "{slot:?}");
    assert_eq!(g.asked().await, vec![(peer(1), zero(), tip), (peer(2), zero(), tip)]);
    let status = g.owner.handle.status.borrow().clone();
    assert_eq!(status.owed, requests + usize::from(tip_owed));
    let sent = sent(&g.owner, from);
    assert!(sent.len() <= 1, "{sent:?}");
    assert!(sent.iter().all(|&(.., owed, _)| owed == status.owed), "{sent:?}");
}

/// BL-1137: a correlated reply whose call runs again on a new generation, as a Reanchor lowers
/// the anchor during it, settles on the pin that ran. No status at that pin's `tip_seq` reads
/// nothing owed while there is no list, and that pin's notice sends no second tip diff. A guard,
/// not a fail-first: the rig runs the owner with masternode sync off, which production never
/// does (there a Reanchor ends the run), and its re-run is refused on the lower pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_run_again_on_a_new_generation_settles_on_its_pin() {
    let floor = capture().0;
    let (low, high) = (24, FROM_GENESIS - floor - 30);
    let g = grow_with(FROM_GENESIS, 1, &[low, high]).await;
    assert_eq!(meta(&g.h).anchor.1, floor + high, "anchored at the higher pack");
    assert_eq!(g.asked().await, vec![(peer(1), zero(), captured(FROM_GENESIS).hash())]);
    let from = g.owner.probe.statuses.lock().len();
    let takes = || g.owner.probe.takes.load(Ordering::SeqCst);
    let before = takes();
    let reanchor = BirthReanchor::new(&g.host.handle());
    let guard = Arc::clone(&g.host.source().borrow().guard);
    let (lowered, lowering) = tokio::sync::oneshot::channel();
    g.host.pinned().expect("live").on_read(move || {
        let rt = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let _ = lowered.send(rt.block_on(reanchor.reanchor(floor + low + 1)));
        });
        while !guard.retiring() {
            std::thread::yield_now();
        }
    });
    let reply = MnInput::Reply(MnReply {
        peer: peer(1),
        payload: diff(&g.oracle, FROM_GENESIS),
    });
    g.owner.inputs.send(reply).await.unwrap();
    let out = lowering.await.expect("the Reanchor ran");
    assert!(matches!(out, ReanchorOutcome::Lowered(..)), "{out:?}");
    // The subscriber is polled first: the new generation's notice is handled before this read.
    read(&g.owner, |_| ()).await;
    assert_eq!(*g.owner.probe.opened.lock(), vec![ChainGen(1), ChainGen(2)]);
    // Commits: the re-run's open and its own call, then generation 2's notice.
    assert_eq!(takes() - before, 3, "the notice ran before the count");
    let pin = g.host.pinned().expect("live");
    let target = captured(floor + low).hash();
    assert_eq!((pin.gen, pin.snap.tip.tip_hash), (ChainGen(2), target));
    let seq = pin.snap.tip_seq;
    let sent = sent(&g.owner, from);
    assert!(sent.iter().any(|&(_, s, ..)| s == seq), "{sent:?}");
    let owing = |&(_, s, owed, list): &(u64, u64, usize, Option<u32>)| {
        s != seq || list.is_some() || owed > 0
    };
    assert!(sent.iter().all(owing), "{sent:?}");
    let asked = g.asked().await;
    assert_eq!(asked.iter().filter(|(.., t)| *t == target).count(), 1, "{asked:?}");
}
