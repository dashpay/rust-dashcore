//! The masternode request pump (SB15 §2.5, A7p's S4-1a part) on a mock clock, over the real
//! engine on the capture's stationary chain: rounds on sparse peers, the coverage class, a
//! background lookup's key, correlation, and blame by cause. Then the pump in the driver and
//! the owner, on the mock network.

use crate::network::PeerRef;
use std::collections::BTreeSet;
use std::io::Read as _;
use std::iter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dash_chain::{AncestryError, AnchoredAncestry, BlockRef, StoreError};
use dash_clock::{Clock, NodeSeconds};
use dash_consensus::primitives::{P2pMnListDiff, P2pQrInfo};
use dash_consensus::BlockId;
use dash_kv::Commit;
use dash_mnlist::{
    Blame, CaptureRig, Coverage, Lookup, MasternodeListEngine, MnChain, MnReject, MnRequest, Mode,
    RequestKey,
};
use dash_primitives::MerkleRoot;
use dash_types::codec::BaseCodec;
use serde_json::Value;

use super::initial_sync::{
    diff, host_at, low, owner as driven_owner, ran_on, reply, until, FROM_GENESIS,
};
use super::mn_lookup::quorum_at_height;
use super::mn_open::{captured, testnet_host_at};
use super::mn_owner::{apply as apply_input, at_gen, payload, read};
use super::*;
use crate::client::chain::driver::hooks::InputKind;
use crate::client::chain::driver::Driver;
use crate::client::chain::mn_owner::{
    reject_halt, spawn_owner, Halt, Handover, MnInput, MnOwner, MnPayload, MnReply,
};
use crate::client::chain::pump::log::{MnRequestLog, Outcome};
use crate::client::chain::pump::{
    qrinfo_answers, qrinfo_bases_fit, Correlated, HostPump, KeyClass, MnNet, Pump, PumpEvent,
    PumpOut, Sent, TipSlot, TipView, COOLDOWN, DIFF_DEADLINE, QRINFO_DEADLINES,
};
use crate::client::mn_status::Resolved;
use crate::client::quorum_lookup::{
    MnQueries, QuorumLookupBridge, QuorumLookupEngine as _, QuorumQuery,
};
use crate::error::SpvError;
use crate::test_utils::{test_socket_address, MockNetworkManager};

/// The block the lookup rig's tip reaches: the Platform quorum mined there is fetched.
pub(super) const MINED: u32 = 1_574_531;
/// The capture's block the plain rig reaches.
pub(super) const TIP: u32 = 1_574_496;

pub(super) fn peer(n: u8) -> PeerRef {
    PeerRef::mock(test_socket_address(n), u64::from(n - 1))
}

/// A mock steady clock: it moves only when a test advances it.
pub(super) struct StepClock {
    start: Instant,
    secs: AtomicU64,
}

impl Default for StepClock {
    fn default() -> Self {
        StepClock {
            start: Instant::now(),
            secs: AtomicU64::new(0),
        }
    }
}

impl StepClock {
    pub(super) fn advance(&self, secs: u64) {
        self.secs.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for StepClock {
    fn node_now(&self) -> NodeSeconds {
        NodeSeconds(2_000_000_000)
    }

    fn steady(&self) -> Instant {
        self.start + Duration::from_secs(self.secs.load(Ordering::SeqCst))
    }
}

/// The Platform quorum mined at [`MINED`], looked up there.
pub(super) fn platform(rig: &CaptureRig) -> QuorumQuery {
    let llmq_type = rig.config.params().consensus.llmq_type_platform;
    QuorumQuery {
        llmq_type,
        quorum_hash: rig.quorum(llmq_type, 1_574_520).expect("Core lists it").0,
        height: MINED,
    }
}

/// The rig's lists at the block below [`MINED`] and its tip at [`MINED`], with every request
/// no capture answers failed.
pub(super) fn mined_rig() -> CaptureRig {
    let mut rig = CaptureRig::testnet(TIP);
    rig.advance(MINED - 1);
    rig.chain.set_tip(MINED);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
    for r in rig.pump() {
        rig.fail(r.key());
    }
    rig
}

/// [`mined_rig`], then a lookup of [`platform`]'s quorum waiting on its one fetch, whose key it
/// returns.
pub(super) fn lookup_rig() -> (CaptureRig, RequestKey) {
    let mut rig = mined_rig();
    let q = platform(&rig);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.fetch_lookup(q.llmq_type, &q.quorum_hash, q.height, chain, config).expect("asked");
    assert!(rig.engine.is_waiting(q.llmq_type, &q.quorum_hash, q.height));
    let requests = rig.engine.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(rig.reply(&requests[0]).is_some(), "Core's reply is captured");
    (rig, requests[0].key())
}

/// A host's pump on a mock clock over a rig's engine: each engine call is followed by
/// `reconcile` against the engine's requests, or against `wanted` when a test sets it; with
/// `tip`, the tip slot against the tip diff on the rig, or `view` when a test sets it.
pub(super) struct Bench {
    pub(super) rig: CaptureRig,
    pub(super) pump: Pump,
    pub(super) now: Instant,
    pub(super) wanted: Option<Vec<MnRequest>>,
    pub(super) tip: bool,
    pub(super) view: Option<TipView>,
}

impl Bench {
    pub(super) fn new(rig: CaptureRig, class: KeyClass, peers: &[u8]) -> Self {
        let now = Instant::now();
        let mut pump = Pump::new(class);
        pump.set_tie(0);
        pump.peers_updated(peers.iter().map(|n| peer(*n)).collect(), now);
        Bench {
            rig,
            pump,
            now,
            wanted: None,
            tip: false,
            view: None,
        }
    }

    pub(super) fn reconcile(&mut self) -> Vec<PumpOut> {
        self.reconcile_quiet();
        self.outs()
    }

    pub(super) fn want(&mut self, wanted: Vec<MnRequest>) -> Vec<PumpOut> {
        self.wanted = Some(wanted);
        self.reconcile()
    }

    /// Advances the clock `secs`, then the pump timer.
    pub(super) fn after(&mut self, secs: u64) -> Vec<PumpOut> {
        self.now += Duration::from_secs(secs);
        self.pump.tick(self.now);
        self.outs()
    }

    pub(super) fn outs(&mut self) -> Vec<PumpOut> {
        iter::from_fn(|| self.pump.take()).collect()
    }

    /// A reply from `from`: correlated, then applied, then its outcome, then reconcile. `None`
    /// when it is obsolete: no engine call.
    pub(super) fn reply(
        &mut self,
        from: PeerRef,
        payload: &MnPayload,
    ) -> Option<Result<(), MnReject>> {
        self.reply_on(from, payload, None)
    }

    pub(super) fn reply_on(
        &mut self,
        from: PeerRef,
        payload: &MnPayload,
        chain: Option<&dyn MnChain>,
    ) -> Option<Result<(), MnReject>> {
        let chain = chain.unwrap_or(&self.rig.chain);
        let c = self
            .pump
            .correlate(from.clone(), payload, chain, &self.rig.config)
            .expect("the chain reads")?;
        let r = apply(&mut self.rig.engine, payload, chain, &self.rig.config);
        self.pump.outcome(&c, from, r.as_ref().map(drop), self.now);
        let view = self.view(chain);
        let wanted = self.wanted.clone().unwrap_or_else(|| self.rig.engine.requests());
        self.pump.reconcile_tip(wanted, view, self.now);
        Some(r)
    }

    pub(super) fn reconcile_quiet(&mut self) {
        self.reconcile_on(None);
    }

    /// Reconcile, the tip slot read on `chain` or the rig's.
    pub(super) fn reconcile_on(&mut self, chain: Option<&dyn MnChain>) {
        let view = self.view(chain.unwrap_or(&self.rig.chain));
        let wanted = self.wanted.clone().unwrap_or_else(|| self.rig.engine.requests());
        self.pump.reconcile_tip(wanted, view, self.now);
    }

    /// The tip slot's view on `chain`: none without `tip` or `view`.
    fn view(&self, chain: &dyn MnChain) -> Option<TipView> {
        match (&self.view, self.tip) {
            (Some(view), _) => Some(view.clone()),
            (None, true) => Some(
                self.pump
                    .tip_view(&self.rig.engine, chain, &self.rig.config)
                    .expect("the chain reads"),
            ),
            (None, false) => None,
        }
    }

    /// Core's reply to the outstanding request `key`.
    pub(super) fn core(&self, key: RequestKey) -> MnPayload {
        let req = self.request(key);
        payload(&self.rig, &req).expect("captured")
    }

    pub(super) fn request(&self, key: RequestKey) -> MnRequest {
        self.rig.engine.requests().into_iter().find(|r| r.key() == key).expect("outstanding")
    }

    pub(super) fn log(&self) -> &MnRequestLog {
        &self.pump.log
    }
}

pub(super) fn apply(
    engine: &mut MasternodeListEngine,
    payload: &MnPayload,
    chain: &dyn MnChain,
    cfg: &dash_mnlist::LlmqConfig,
) -> Result<(), MnReject> {
    match payload {
        MnPayload::Diff(d) => engine.apply_diff(d, chain, cfg).map(drop),
        MnPayload::QrInfo(q) => engine.apply_qrinfo(q, chain, cfg).map(drop),
        MnPayload::Failed(_) => unreachable!("a reply"),
    }
}

pub(super) fn sends(outs: &[PumpOut]) -> Vec<(PeerRef, RequestKey)> {
    outs.iter()
        .filter_map(|o| match o {
            PumpOut::Send(peer, req) => Some((peer.clone(), req.key())),
            _ => None,
        })
        .collect()
}

// ---- sparse peers -----------------------------------------------------------------------------

/// One peer: the attempt times out, the round ends after that one attempt, nothing is sent for
/// 30 s, and round 2's attempt is answered.
#[test]
fn one_peer_times_out_once_and_round_two_succeeds() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    assert!(b.after(59).is_empty());
    assert!(b.after(1).is_empty(), "the round ends after one attempt");
    assert_eq!(b.pump.inflight()[&key].round, 1);
    assert!(b.after(29).is_empty(), "nothing is sent in the cooldown");
    assert_eq!(sends(&b.after(1)), vec![(peer(1), key)]);
    let reply = b.core(key);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.rig.engine.requests().is_empty() && b.pump.inflight().is_empty());
    assert_eq!((b.log().count(Outcome::Timeout), b.log().count(Outcome::RoundSpent)), (1, 1));
    assert_eq!((b.log().count(Outcome::Applied), b.log().count(Outcome::Failed)), (1, 0));
}

/// Two peers: each times out once, the round ends after those two attempts, nothing is sent
/// for 30 s, and round 2's attempt is answered.
#[test]
fn two_peers_time_out_once_each_and_round_two_succeeds() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    assert_eq!(sends(&b.after(60)), vec![(peer(2), key)], "the next peer at once");
    assert!(b.after(60).is_empty(), "the round ends after two attempts");
    assert_eq!(b.pump.inflight()[&key].tried, vec![peer(1), peer(2)]);
    assert!(b.after(29).is_empty(), "nothing is sent in the cooldown");
    assert_eq!(sends(&b.after(1)), vec![(peer(1), key)]);
    let reply = b.core(key);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.pump.inflight().is_empty());
    assert_eq!(b.log().count(Outcome::RoundSpent), 1);
}

/// Every attempt failing ends in exactly one `Failed` after two spent rounds; the host's
/// `request_failed` drops the key and nothing is sent again.
#[test]
fn every_attempt_failing_ends_in_one_request_failed_after_two_rounds() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    assert!(b.after(60).is_empty());
    assert_eq!(sends(&b.after(30)), vec![(peer(1), key)]);
    assert_eq!(b.after(60), vec![PumpOut::Failed(key)]);
    b.rig.fail(key);
    assert!(b.reconcile().is_empty());
    for _ in 0..4 {
        assert!(b.after(60).is_empty(), "nothing is sent again");
    }
    assert_eq!((b.log().count(Outcome::RoundSpent), b.log().count(Outcome::Failed)), (2, 1));
    assert!(b.pump.inflight().is_empty());
}

/// No eligible peer sends nothing and spends nothing; a peer arriving starts the round.
#[test]
fn no_eligible_peer_spends_nothing() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[]);
    assert!(b.reconcile().is_empty());
    for _ in 0..10 {
        assert!(b.after(60).is_empty());
    }
    assert!(b.log().entries().is_empty());
    let sent = &b.pump.inflight()[&key];
    assert_eq!((sent.round, sent.tried.len()), (0, 0));
    b.pump.peers_updated(vec![peer(3)], b.now);
    assert_eq!(sends(&b.outs()), vec![(peer(3), key)]);
}

/// A disconnect and a `false` send are failed attempts, never penalties; a tried peer that
/// reconnects is still in `tried`.
#[test]
fn a_disconnect_is_a_failed_attempt_and_no_penalty() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    b.pump.peer_lost(peer(1), b.now);
    assert_eq!(sends(&b.outs()), vec![(peer(2), key)]);
    b.pump.send_failed(key, peer(2), b.now);
    let outs = b.outs();
    assert!(outs.is_empty(), "no eligible peer left untried: {outs:?}");
    b.pump.peers_updated(vec![peer(1), peer(2)], b.now);
    assert!(b.outs().is_empty(), "the round is spent: both are in tried");
    assert_eq!(b.pump.inflight()[&key].round, 1);
    assert_eq!(b.log().count(Outcome::Disconnected), 2);
    assert_eq!(b.log().count(Outcome::Payload), 0);
}

// ---- the coverage class -----------------------------------------------------------------------

/// A deferred engine fed Core's diffs from genesis to `TIP - 9`, its coverage at `TIP`
/// `Pending` on the one diff to `TIP - 8`, which Core's step diff answers.
fn coverage_rig() -> (CaptureRig, RequestKey) {
    let mut rig = CaptureRig::testnet(TIP);
    let mut engine = MasternodeListEngine::new(Mode::Client).with_deferred_verification();
    for h in FROM_GENESIS..TIP - 8 {
        let MnPayload::Diff(d) = diff(&rig, h) else {
            unreachable!("a diff")
        };
        engine.apply_diff(&d, &rig.chain, &rig.config).expect("Core's diff");
    }
    assert_eq!(engine.coverage(&rig.chain, &rig.config), Ok(Coverage::Pending));
    let requests = engine.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    rig.engine = engine;
    assert!(rig.reply(&requests[0]).is_some(), "Core's step diff answers it");
    (rig, requests[0].key())
}

/// A coverage key with one peer gets one `RoundSpent` per round, at most one round per 30 s,
/// and never `Failed`; it is answered once the peer is.
#[test]
fn a_coverage_key_spends_rounds_and_never_fails() {
    let (rig, key) = coverage_rig();
    let mut b = Bench::new(rig, KeyClass::Coverage, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    for _ in 0..5 {
        assert!(b.after(59).is_empty());
        assert_eq!(
            b.after(1),
            vec![PumpOut::RoundSpent {
                key,
                tried: vec![peer(1)],
            }]
        );
        assert!(b.after(29).is_empty(), "at most one round per 30 s");
        assert_eq!(sends(&b.after(1)), vec![(peer(1), key)]);
    }
    assert_eq!(b.log().count(Outcome::Failed), 0);
    let reply = b.core(key);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert_eq!(b.rig.engine.coverage(&b.rig.chain, &b.rig.config), Ok(Coverage::Covered));
    b.reconcile_quiet();
    assert!(b.pump.inflight().is_empty());
    for _ in 0..3 {
        assert!(b.after(90).is_empty());
    }
}

// ---- a background lookup, the pump side -------------------------------------------------------

/// A lookup's fetch keeps its rounds after its caller is gone; the peer recovers in the
/// cooldown, the reply lands, and the lookup reads `Found` with no new request.
#[test]
fn a_lookup_key_keeps_its_rounds_and_is_answered_with_no_new_request() {
    let (rig, key) = lookup_rig();
    let q = platform(&rig);
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    assert!(b.after(60).is_empty(), "a round spent while the caller is gone");
    assert_eq!(sends(&b.after(30)), vec![(peer(1), key)]);
    let reply = b.core(key);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    let CaptureRig {
        engine,
        chain,
        config,
    } = &b.rig;
    let found = engine.lookup_quorum(q.llmq_type, &q.quorum_hash, q.height, chain, config);
    assert!(matches!(found, Ok(Lookup::Found(_))), "{found:?}");
    assert!(engine.requests().is_empty(), "no new request");
    assert!(!engine.is_waiting(q.llmq_type, &q.quorum_hash, q.height));
    assert!(b.outs().is_empty() && b.pump.inflight().is_empty());
}

// ---- correlation ------------------------------------------------------------------------------

fn qrinfo_request(rig: &CaptureRig, height: u32) -> MnRequest {
    MnRequest::QrInfo {
        request: rig.chain.hash(height),
        request_height: height,
        bases: Vec::new(),
    }
}

/// `qrinfo` A cancelled on a reorg and B sent to the same peer: A's honest reply calls no
/// engine, penalises no one and leaves B's `Sent` as it was; B's reply then applies.
#[test]
fn a_cancelled_qrinfos_reply_is_obsolete_and_the_new_one_applies() {
    let rig = CaptureRig::testnet(TIP);
    let a = qrinfo_request(&rig, 1_574_208);
    let b_req = qrinfo_request(&rig, TIP);
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.want(vec![a.clone()])), vec![(peer(1), a.key())]);
    assert_eq!(sends(&b.want(vec![b_req.clone()])), vec![(peer(1), b_req.key())]);
    let sent_b = b.pump.inflight()[&b_req.key()].clone();
    let progress = b.rig.engine.progress();
    let a_reply = payload(&b.rig, &a).expect("captured");
    assert_eq!(b.reply(peer(1), &a_reply), None, "no engine call");
    assert_eq!(b.rig.engine.progress(), progress);
    assert_eq!(b.pump.inflight()[&b_req.key()], sent_b, "B's Sent is untouched");
    assert!(b.outs().is_empty(), "no penalty");
    let b_reply = payload(&b.rig, &b_req).expect("captured");
    b.wanted = Some(Vec::new());
    assert_eq!(b.reply(peer(1), &b_reply), Some(Ok(())));
    assert_eq!(b.log().count(Outcome::Obsolete), 1);
    assert_eq!(b.log().count(Outcome::Applied), 1);
}

#[tokio::test]
async fn a_reconnected_peer_cannot_answer_the_old_connections_request() {
    let (rig, key) = lookup_rig();
    let (mut hp, net) = host_pump(1, KeyClass::Engine).await;
    hp.pump.reconcile(rig.engine.requests(), hp.now());
    hp.flush().await;
    let old = net.peer(test_socket_address(1));
    net.set_connected(0);
    net.set_connected(1);
    let live = net.peer(old.addr());
    assert_ne!(old.conn(), live.conn());
    let payload = payload(&rig, &hp.pump.inflight()[&key].req).unwrap();
    assert!(hp.pump.correlate(live.clone(), &payload, &rig.chain, &rig.config).unwrap().is_none());
    hp.on(PumpEvent::Peers(vec![live.clone()]));
    hp.flush().await;
    assert_eq!(net.sent_connections(), [old.conn(), live.conn()]);
    assert!(hp.pump.correlate(old, &payload, &rig.chain, &rig.config).unwrap().is_none());
    assert!(hp.pump.correlate(live, &payload, &rig.chain, &rig.config).unwrap().is_some());
}

/// An unsolicited reply, one to the target from another base, one from another peer and a
/// duplicate are each dropped as `Obsolete`: no engine call, no attempt spent, no penalty.
#[test]
fn unsolicited_other_peer_and_duplicate_replies_are_obsolete() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    let unsolicited = diff(&b.rig, MINED - 1);
    let reply = b.core(key);
    let MnPayload::Diff(d) = &reply else {
        unreachable!("a diff")
    };
    let other_base = rebased(d, b.rig.chain.hash(MINED - 2));
    let sent = b.pump.inflight()[&key].clone();
    assert_eq!(b.reply(peer(1), &unsolicited), None);
    assert_eq!(b.reply(peer(1), &other_base), None, "the target from another base");
    assert_eq!(b.reply(peer(2), &reply), None, "from a peer not asked");
    assert_eq!(b.pump.inflight()[&key], sent);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert_eq!(b.reply(peer(1), &reply), None, "a duplicate");
    assert_eq!(b.log().count(Outcome::Obsolete), 4);
    assert!(b.outs().is_empty(), "nothing sent, no penalty");
}

/// `d` naming `base` as its base.
fn rebased(d: &P2pMnListDiff, base: dash_primitives::BlockHash) -> MnPayload {
    let d = dash_p2p_core::MnListDiff::new(
        d.format(),
        d.version(),
        base,
        d.block_hash(),
        d.cb_tx_merkle_tree().clone(),
        d.cb_tx().clone(),
        d.deleted_mns().clone(),
        d.mn_list().clone(),
        d.deleted_quorums().clone(),
        d.new_quorums().clone(),
        d.quorum_cl_sigs().clone(),
    );
    MnPayload::Diff(Box::new(P2pMnListDiff::new(d).expect("the side-car builds")))
}

/// A `getmnlistd` to a made-up block `n`.
fn made_up(n: u16) -> MnRequest {
    let mut hash = [0; 32];
    hash[..2].copy_from_slice(&n.to_le_bytes());
    hash[31] = 1;
    MnRequest::MnListDiff {
        base: None,
        target: dash_primitives::BlockHash::from(hash),
        target_height: u32::from(n),
    }
}

/// The caps: at most 4 in flight per peer, 1 `getqrinfo` per peer and 20 in all; a key at a
/// busy peer waits and spends nothing.
#[test]
fn the_caps_hold() {
    let mut pump = Pump::new(KeyClass::Engine);
    let now = Instant::now();
    pump.peers_updated(vec![peer(1)], now);
    pump.reconcile((0..6).map(made_up).collect(), now);
    let outs: Vec<_> = iter::from_fn(|| pump.take()).collect();
    assert_eq!(sends(&outs).len(), 4, "4 per peer");
    assert!(pump.inflight().values().all(|s| s.tried.is_empty() && s.round == 0));
    let rig = CaptureRig::testnet(TIP);
    let qr = vec![qrinfo_request(&rig, 1_574_208), qrinfo_request(&rig, TIP)];
    let mut pump = Pump::new(KeyClass::Engine);
    pump.peers_updated(vec![peer(1)], now);
    pump.reconcile(qr, now);
    assert_eq!(sends(&iter::from_fn(|| pump.take()).collect::<Vec<_>>()).len(), 1, "1 qrinfo");
    let mut pump = Pump::new(KeyClass::Engine);
    pump.peers_updated((1..=6).map(peer).collect(), now);
    pump.reconcile((0..25).map(made_up).collect(), now);
    let outs: Vec<_> = iter::from_fn(|| pump.take()).collect();
    assert_eq!(sends(&outs).len(), 20, "20 in all");
}

/// A `getqrinfo` waits 10 s, then 30 s, then 60 s on its next attempts; a `getmnlistd` 60 s.
#[test]
fn the_deadlines_follow_the_schedule() {
    let rig = CaptureRig::testnet(TIP);
    let req = qrinfo_request(&rig, TIP);
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2, 3]);
    assert_eq!(sends(&b.want(vec![req.clone()])), vec![(peer(1), req.key())]);
    assert!(b.after(9).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(3), req.key())]);
    assert!(b.after(29).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(2), req.key())]);
    assert!(b.after(59).is_empty());
    assert!(b.after(1).is_empty(), "the round is spent");
    assert_eq!(b.pump.inflight()[&req.key()].round, 1);
    assert_eq!(sends(&b.want(vec![made_up(1)])), vec![(peer(1), made_up(1).key())]);
    assert!(b.after(59).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(2), made_up(1).key())]);
}

/// One peer: a `getqrinfo`'s attempts wait 10 s, then 30 s, then 60 s, with the cooldown
/// between its rounds; the cooldown does not restart the schedule.
#[test]
fn a_qrinfo_deadline_follows_its_attempts_on_one_peer() {
    let rig = CaptureRig::testnet(TIP);
    let req = qrinfo_request(&rig, TIP);
    let key = req.key();
    let mut b = Bench::new(rig, KeyClass::Coverage, &[1]);
    assert_eq!(sends(&b.want(vec![req])), vec![(peer(1), key)]);
    for wait in [10, 30, 60, 60] {
        assert!(b.after(wait - 1).is_empty(), "{wait} s");
        assert_eq!(
            b.after(1),
            vec![PumpOut::RoundSpent {
                key,
                tried: vec![peer(1)],
            }],
            "{wait} s"
        );
        assert!(b.after(29).is_empty(), "the cooldown");
        assert_eq!(sends(&b.after(1)), vec![(peer(1), key)]);
    }
}

/// Two peers: a `getqrinfo` waits 10 s on the first and 30 s on the second, then after the
/// cooldown 60 s on each; the end of that second round is its `Failed`.
#[test]
fn a_qrinfo_deadline_follows_its_attempts_across_rounds() {
    let rig = CaptureRig::testnet(TIP);
    let req = qrinfo_request(&rig, TIP);
    let key = req.key();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    assert_eq!(sends(&b.want(vec![req])), vec![(peer(1), key)]);
    assert!(b.after(9).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(2), key)]);
    assert!(b.after(29).is_empty());
    assert!(b.after(1).is_empty(), "the round is spent");
    assert_eq!(sends(&b.after(30)), vec![(peer(1), key)]);
    assert!(b.after(59).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(2), key)]);
    assert!(b.after(59).is_empty());
    assert_eq!(b.after(1), vec![PumpOut::Failed(key)]);
}

/// The SB11 captures with `qrinfo`s: their `block_hashes` from their floor, their genesis, and
/// each `qrinfo` with its request.
fn captures() -> Vec<(Vec<dash_primitives::BlockHash>, u32, dash_primitives::BlockHash, Vec<Value>)>
{
    let testnet = llmq_config(&ClientConfig::new(Network::Testnet)).expect("testnet");
    let testnet = testnet.params().consensus.hash_genesis_block;
    ["sb11-regtest-v24.0", "sb11-testnet-v24.0"]
        .into_iter()
        .map(|name| {
            let path = format!(
                "{}/../dash-mnlist/tests/data/{name}.captures.json.gz",
                env!("CARGO_MANIFEST_DIR")
            );
            let mut json = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(path).expect("the capture"))
                .read_to_string(&mut json)
                .expect("gzipped json");
            let v: Value = serde_json::from_str(&json).expect("json");
            let floor = v["floor"].as_u64().map_or(0, |f| u32::try_from(f).expect("a height"));
            let hashes: Vec<_> = v["block_hashes"]
                .as_array()
                .expect("hashes")
                .iter()
                .map(|h| {
                    let mut b: [u8; 32] = hex_conservative::decode_to_vec(h.as_str().expect("hex"))
                        .expect("hex")
                        .try_into()
                        .expect("32 bytes");
                    b.reverse();
                    dash_primitives::BlockHash::from(b)
                })
                .collect();
            let genesis = match floor {
                0 => hashes[0],
                _ => dash_primitives::BlockHash::from(*testnet.as_bytes()),
            };
            (hashes, floor, genesis, v["qrinfos"].as_array().expect("qrinfos").clone())
        })
        .collect()
}

/// The capture control: every SB11 `qrinfo` capture passes the base-compatibility rule (rule 2)
/// against its recorded request, and fails it against no bases where it was asked with some.
/// The testnet ones, asked at their cycle's first block, also pass rule 1, and fail it for
/// another cycle. The regtest ones are asked at lock heights, not cycle starts: rule 2 only.
#[test]
fn every_captured_qrinfo_passes_the_base_rule_against_its_request() {
    let mut checked = 0;
    for (hashes, floor, genesis, qrinfos) in captures() {
        let at = |h: u32| hashes[(h - floor) as usize];
        let ancestor = |hash: dash_primitives::BlockHash, height: u32| {
            let of = hashes.iter().position(|h| *h == hash).map(|i| i as u32 + floor);
            Ok::<_, ()>(of.filter(|h| *h >= height).map(|_| at(height)))
        };
        for q in &qrinfos {
            let bytes =
                hex_conservative::decode_to_vec(q["payload"].as_str().expect("hex")).expect("hex");
            let info = dash_p2p_core::QrInfo::decode(&mut &bytes[..]).expect("Core's qrinfo");
            let info = P2pQrInfo::new(info).expect("the side-car builds");
            let height = u32::try_from(q["request_height"].as_u64().expect("a height")).unwrap();
            let bases: Vec<_> = q["base_heights"]
                .as_array()
                .expect("bases")
                .iter()
                .map(|b| at(u32::try_from(b.as_u64().expect("a height")).unwrap()))
                .collect();
            let what = format!("{height} {:?}", q["base_heights"]);
            assert!(qrinfo_bases_fit(&info, &bases, genesis), "{what}");
            if !bases.is_empty() {
                assert!(!qrinfo_bases_fit(&info, &[], genesis), "{what}");
            }
            if floor > 0 {
                let request = (at(height), height);
                assert_eq!(qrinfo_answers(&info, request, &bases, genesis, ancestor), Ok(true));
                let other = (at(height - 288), height - 288);
                assert_eq!(qrinfo_answers(&info, other, &bases, genesis, ancestor), Ok(false));
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 14);
}

// ---- penalties by cause -----------------------------------------------------------------------

/// A diff Core serves to a block whose base the rig's engine no longer holds whole: `UnknownBase`.
pub(super) fn released_base(rig: &mut CaptureRig) -> MnRequest {
    for h in (TIP - 300..TIP).rev() {
        let req = MnRequest::MnListDiff {
            base: Some(rig.chain.hash(h - 1)),
            target: rig.chain.hash(h),
            target_height: h,
        };
        let Some(MnPayload::Diff(d)) = payload(rig, &req) else {
            continue;
        };
        if matches!(
            rig.engine.apply_diff(&d, &rig.chain, &rig.config),
            Err(MnReject::UnknownBase(_))
        ) {
            return req;
        }
    }
    panic!("no released base")
}

/// An honest correlated diff whose base retention released (`UnknownBase`): no penalty and no
/// attempt spent; the same request is sent again after the cooldown. A request from a new base,
/// which the test supplies as the wanted one (the engine never rebases an outstanding request),
/// is sent at once.
#[test]
fn an_honest_diff_from_a_released_base_is_local() {
    let mut rig = CaptureRig::testnet(TIP);
    let req = released_base(&mut rig);
    let key = req.key();
    let reply = payload(&rig, &req).expect("captured");
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    assert_eq!(sends(&b.want(vec![req.clone()])), vec![(peer(1), key)]);
    let r = b.reply(peer(1), &reply).expect("correlated");
    assert!(matches!(&r, Err(e @ MnReject::UnknownBase(_)) if e.blame() == Blame::Local));
    let sent = &b.pump.inflight()[&key];
    assert_eq!(
        (sent.peer.as_ref(), sent.tried.len(), sent.round),
        (None, 0, 0),
        "no attempt spent"
    );
    assert_eq!(sent.cooldown_until, Some(b.now + COOLDOWN));
    assert!(b.outs().is_empty(), "no penalty, and the same request waits");
    assert!(b.after(29).is_empty());
    assert_eq!(sends(&b.after(1)), vec![(peer(2), key)], "the next tied peer");
    assert!(b.reply(peer(2), &reply).is_some());
    let MnRequest::MnListDiff {
        target,
        target_height,
        ..
    } = req
    else {
        unreachable!()
    };
    let rebased = MnRequest::MnListDiff {
        base: None,
        target,
        target_height,
    };
    assert_eq!(sends(&b.want(vec![rebased])), vec![(peer(1), key)], "sent at once");
    assert_eq!(b.log().count(Outcome::Local), 2);
    assert_eq!(b.log().count(Outcome::Payload), 0);
}

/// A `Local` refusal in the second round keeps the round already spent: the end of that round
/// is the key's `Failed`.
#[test]
fn a_local_refusal_keeps_the_rounds_spent() {
    let mut rig = CaptureRig::testnet(TIP);
    let req = released_base(&mut rig);
    let key = req.key();
    let reply = payload(&rig, &req).expect("captured");
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.want(vec![req])), vec![(peer(1), key)]);
    assert!(b.after(60).is_empty(), "round 1 is spent");
    assert_eq!(sends(&b.after(30)), vec![(peer(1), key)]);
    let r = b.reply(peer(1), &reply).expect("correlated");
    assert_eq!(r.as_ref().map_err(MnReject::blame), Err(Blame::Local));
    let sent = &b.pump.inflight()[&key];
    assert_eq!((sent.peer.as_ref(), sent.round), (None, 1), "the round spent is kept");
    assert_eq!(sends(&b.after(30)), vec![(peer(1), key)]);
    assert_eq!(b.after(60), vec![PumpOut::Failed(key)]);
}

/// One slow peer: its reply after the deadline, in the cooldown, is the key's reply and is
/// applied with no second attempt. The same reply from another peer, and that peer's reply
/// from another base, are `Obsolete`.
#[test]
fn a_slow_peers_reply_in_the_cooldown_is_applied() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    assert!(b.after(60).is_empty(), "the round is spent");
    let reply = b.core(key);
    let MnPayload::Diff(d) = &reply else {
        unreachable!("a diff")
    };
    let other_base = rebased(d, b.rig.chain.hash(MINED - 2));
    assert_eq!(b.reply(peer(2), &reply), None, "from another peer");
    assert_eq!(b.reply(peer(1), &other_base), None, "from another base");
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert!(b.rig.engine.requests().is_empty() && b.pump.inflight().is_empty());
    assert_eq!(b.log().count(Outcome::Obsolete), 2);
    assert_eq!(b.log().count(Outcome::Timeout), 1);
    assert!(b.after(30).is_empty(), "no second attempt");
}

/// Core's diff from genesis to [`FROM_GENESIS`], asked with a null base.
pub(super) fn from_genesis(rig: &CaptureRig) -> (MnRequest, P2pMnListDiff) {
    let req = MnRequest::MnListDiff {
        base: None,
        target: rig.chain.hash(FROM_GENESIS),
        target_height: FROM_GENESIS,
    };
    let Some(MnPayload::Diff(d)) = payload(rig, &req) else {
        panic!("captured")
    };
    (req, *d)
}

/// `d` with another block's coinbase, which its proof does not prove: `CbTxProof`.
pub(super) fn bad_proof(d: &P2pMnListDiff, rig: &CaptureRig) -> MnPayload {
    let MnPayload::Diff(other) = diff(rig, TIP) else {
        unreachable!("a diff")
    };
    let d = dash_p2p_core::MnListDiff::new(
        d.format(),
        d.version(),
        d.base_block_hash(),
        d.block_hash(),
        d.cb_tx_merkle_tree().clone(),
        other.cb_tx().clone(),
        d.deleted_mns().clone(),
        d.mn_list().clone(),
        d.deleted_quorums().clone(),
        d.new_quorums().clone(),
        d.quorum_cl_sigs().clone(),
    );
    MnPayload::Diff(Box::new(P2pMnListDiff::new(d).expect("the side-car builds")))
}

/// `d` with its last masternode entry gone: `MnListRoot`.
fn bad_list_root(d: &P2pMnListDiff, _: &CaptureRig) -> MnPayload {
    let mut mn_list = d.mn_list().clone();
    assert!(mn_list.pop().is_some());
    let d = dash_p2p_core::MnListDiff::new(
        d.format(),
        d.version(),
        d.base_block_hash(),
        d.block_hash(),
        d.cb_tx_merkle_tree().clone(),
        d.cb_tx().clone(),
        d.deleted_mns().clone(),
        mn_list,
        d.deleted_quorums().clone(),
        d.new_quorums().clone(),
        d.quorum_cl_sigs().clone(),
    );
    MnPayload::Diff(Box::new(P2pMnListDiff::new(d).expect("the side-car builds")))
}

/// `d` with its last new quorum gone: `QuorumsRoot`.
fn bad_quorums_root(d: &P2pMnListDiff) -> MnPayload {
    let mut new_quorums = d.new_quorums().clone();
    assert!(new_quorums.pop().is_some());
    let d = dash_p2p_core::MnListDiff::new(
        d.format(),
        d.version(),
        d.base_block_hash(),
        d.block_hash(),
        d.cb_tx_merkle_tree().clone(),
        d.cb_tx().clone(),
        d.deleted_mns().clone(),
        d.mn_list().clone(),
        d.deleted_quorums().clone(),
        new_quorums,
        d.quorum_cl_sigs().clone(),
    );
    MnPayload::Diff(Box::new(P2pMnListDiff::new(d).expect("the side-car builds")))
}

/// A host pump on the mock network's `peers` connected peers and a step clock.
pub(super) async fn host_pump(peers: u32, class: KeyClass) -> (HostPump, Arc<MockNetworkManager>) {
    let network = Arc::new(MockNetworkManager::new());
    network.set_connected(peers);
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::new(StepClock::default()),
        log: MnRequestLog::default(),
        tie: Some(0),
    };
    (HostPump::start(net, class).await, network)
}

/// A correlated reply to `req` from peer 1 that the engine refuses with `blame`'s kind: the
/// attempt is spent, the choke point runs, and the key goes to peer 2. Returns the refusal.
async fn refused_by_peer_one(
    bad: impl Fn(&P2pMnListDiff, &CaptureRig) -> MnPayload,
) -> (MnReject, Arc<MockNetworkManager>, HostPump) {
    let rig = CaptureRig::testnet(TIP);
    let (req, d) = from_genesis(&rig);
    let (mut hp, network) = host_pump(2, KeyClass::Engine).await;
    let mut engine = MasternodeListEngine::new(Mode::Client);
    hp.pump.reconcile(vec![req.clone()], hp.now());
    assert!(hp.flush().await.is_empty());
    assert_eq!(network.sent_on_messages().len(), 1);
    let bad = bad(&d, &rig);
    let c = hp.pump.correlate(peer(1), &bad, &rig.chain, &rig.config).unwrap().expect("correlated");
    let r = apply(&mut engine, &bad, &rig.chain, &rig.config).expect_err("refused");
    assert_eq!(r.blame(), Blame::Payload);
    let now = hp.now();
    hp.pump.outcome(&c, peer(1), Err(&r), now);
    hp.pump.reconcile(vec![req.clone()], now);
    assert!(hp.flush().await.is_empty());
    let sent = network.sent_on_messages();
    assert_eq!(sent.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), vec![peer(1), peer(2)]);
    assert_eq!(hp.pump.inflight()[&req.key()].tried, vec![peer(1)], "the attempt is spent");
    (r, network, hp)
}

/// A bad coinbase proof: one ban, and the next peer.
#[tokio::test]
async fn a_bad_coinbase_proof_bans_once_and_moves_on() {
    let (r, network, hp) = refused_by_peer_one(bad_proof).await;
    assert!(matches!(r, MnReject::CbTxProof(_)), "{r:?}");
    assert_eq!(
        network.reported_connections(),
        [(peer(1).conn(), crate::network::Misbehaviour::InvalidMnListDiff)]
    );
    assert_eq!(hp.pump.log.count(Outcome::Payload), 1);
}

/// A bad `merkleRootMNList`: reported at the choke point with no ban, the attempt spent, and the
/// next peer.
#[tokio::test]
async fn a_bad_list_root_is_reported_with_no_ban() {
    let (r, network, hp) = refused_by_peer_one(bad_list_root).await;
    assert_eq!(r, MnReject::MnListRoot);
    assert_eq!(network.banned_peers().await, Vec::<std::net::SocketAddr>::new());
    assert!(network.misbehaved().is_empty(), "no score");
    assert_eq!(hp.pump.log.count(Outcome::Payload), 1);
}

/// A refusal logs the peer, the reject and the request at `INFO`.
#[tokio::test]
async fn a_refusal_logs_the_peer_and_the_request() {
    let logs = crate::test_utils::log_lines::LogLines::capture();
    let (r, _, _) = refused_by_peer_one(bad_list_root).await;
    let (req, _) = from_genesis(&CaptureRig::testnet(TIP));
    let line = format!(
        "INFO dash_spv::client::chain::pump: refused masternode payload from {} conn=0: {r}; \
         request {req:?}",
        peer(1).addr()
    );
    let lines = logs.take();
    assert_eq!(lines.iter().filter(|l| **l == line).count(), 1, "{lines:#?}");
}

/// The rig's chain whose every lookup fails as a cold read does.
struct FailingChain<'a>(&'a dyn MnChain);

impl MnChain for FailingChain<'_> {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self.0.ancestry()
    }

    fn lookup(&self, _: &dash_primitives::BlockHash) -> Result<Option<BlockId>, AncestryError> {
        Err(AncestryError::Storage(StoreError::Io("a test fault".into())))
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        self.0.active_tip()
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        self.0.merkle_root(id)
    }
}

/// A `View(Storage)` refusal of a correlated reply spends nothing and penalises no one; the host
/// halts on it as a fault, its fail-stop.
#[test]
fn a_storage_refusal_is_a_fault_and_no_penalty() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1]);
    assert_eq!(sends(&b.reconcile()), vec![(peer(1), key)]);
    let reply = b.core(key);
    let chain = CaptureRig::testnet(TIP).chain;
    let failing = FailingChain(&chain);
    let sent = b.pump.inflight()[&key].clone();
    let c =
        b.pump.correlate(peer(1), &reply, &failing, &b.rig.config).unwrap().expect("correlated");
    let r = apply(&mut b.rig.engine, &reply, &failing, &b.rig.config).expect_err("refused");
    assert_eq!(r.blame(), Blame::Storage);
    assert!(matches!(reject_halt(&r), Some(Halt::Fault(_))));
    b.pump.outcome(&c, peer(1), Err(&r), b.now);
    assert_eq!(b.pump.inflight()[&key], sent, "nothing spent");
    assert!(b.outs().is_empty(), "no penalty");
}

/// Timeouts and disconnects through the host's pump reach no choke point.
#[tokio::test]
async fn timeouts_and_disconnects_are_no_penalty() {
    let (rig, key) = lookup_rig();
    let (mut hp, network) = host_pump(3, KeyClass::Engine).await;
    network.refuse_send_to(peer(3).addr(), true);
    hp.pump.reconcile(rig.engine.requests(), hp.now());
    assert!(hp.flush().await.is_empty());
    hp.on(PumpEvent::Lost(peer(1)));
    assert!(hp.flush().await.is_empty());
    assert_eq!(hp.pump.inflight()[&key].peer, Some(peer(2)), "a false send is a disconnect");
    assert_eq!(hp.pump.inflight()[&key].tried, vec![peer(1), peer(3)]);
    let sent = network.sent_on_messages();
    assert_eq!(sent.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), vec![peer(1), peer(2)]);
    assert!(network.banned_peers().await.is_empty() && network.misbehaved().is_empty());
    assert_eq!(hp.pump.log.count(Outcome::Payload), 0);
}

/// Peer 3's connection drops with no peer event read yet. The first send to it fails, the pump
/// reads the connected peers again, and each key wanted after that is handed out once.
#[tokio::test]
async fn a_key_after_a_dropped_peers_failed_send_is_sent_once() {
    let (mut hp, network) = host_pump(3, KeyClass::Engine).await;
    network.set_connected(2);
    for n in 1..=4 {
        let wanted: Vec<_> = (1..=n).map(made_up).collect();
        hp.pump.reconcile(wanted, hp.now());
        assert!(hp.flush().await.is_empty());
    }
    let sent = network.sent_on_messages();
    assert!(sent.iter().all(|(p, _)| *p != peer(3)), "no request goes out on peer 3");
    assert_eq!(sent.len(), 4, "each key goes out once");
    let handed =
        |n: u16| hp.pump.log.sent().iter().filter(|s| s.target_height == u32::from(n)).count();
    let first = (1..=4).find(|n| handed(*n) == 2).expect("one key is handed to peer 3 first");
    assert!(first < 4, "a key is wanted after the failed send");
    for n in first + 1..=4 {
        assert_eq!(handed(n), 1, "key {n} is handed out once, after the failed send");
    }
}

/// Peer 3's connection drops with no peer event read yet, and one pass queues sends for it to
/// more than one key. The flush reads the connected peers once the first of them fails, and
/// every key goes out once, on peer 1 or 2.
#[tokio::test]
async fn keys_queued_for_a_dropped_peer_in_one_flush_each_go_out_once() {
    let (mut hp, network) = host_pump(3, KeyClass::Engine).await;
    network.set_connected(2);
    hp.pump.reconcile((1..=6).map(made_up).collect(), hp.now());
    assert!(hp.flush().await.is_empty());
    assert!(hp.pump.log.sent_count() >= 8, "the pass hands more than one key to peer 3");
    let sent = network.sent_on_messages();
    assert!(sent.iter().all(|(p, _)| *p != peer(3)), "no request goes out on peer 3");
    assert_eq!(sent.len(), 6, "each key goes out once");
    assert!(hp.pump.inflight().values().all(|s| s.peer != Some(peer(3))), "none in flight on 3");
    assert_eq!(hp.pump.peers(), &[peer(1), peer(2)][..]);
}

// ---- the driver and the owner -----------------------------------------------------------------

/// Coverage on a Candidate host at `FROM_GENESIS + H_keep` through the driver's pump on one
/// peer: its diffs are sent, each spent round is fed as `CoverageRoundSpent` at most once per
/// 30 s with no fallback, and a correlated reply applies.
#[tokio::test]
async fn the_driver_sends_coverage_through_the_pump() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let setup = super::initial_sync::testnet(vec![low()], true);
    let tip = FROM_GENESIS + setup.llmq.h_keep();
    let (mut host, setup, mut ingress) = host_at(&h, vec![low()], tip, true).await;
    let network = Arc::new(MockNetworkManager::new());
    let clock = Arc::new(StepClock::default());
    let log = MnRequestLog::default();
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        log: log.clone(),
        tie: Some(0),
    };
    let d = host.drive_on(h.clone(), setup.clone(), Some(net)).expect("a driver");
    reply(&host, &mut ingress, tip + 1, tip, true);
    assert_eq!(ran_on(&d, 1, captured(tip).hash()).await, 1);
    until(|| d.probe.coverage.lock().last().is_some()).await;
    let oracle = super::mn_owner::oracle();
    let asked = || async {
        network
            .sent_on_messages()
            .into_iter()
            .map(|(p, m)| match m {
                dashcore::network::message::NetworkMessage::GetMnListD(g) => {
                    (p, crate::bridge::headers::block_hash_to_base(&g.block_hash))
                }
                m => panic!("{m:?}"),
            })
            .collect::<Vec<_>>()
    };
    let first = asked().await;
    let n = first.len();
    assert!(n > 0 && first.iter().all(|(p, _)| *p == peer(1)), "{first:?}");
    driver_timer(&d, &clock, 60).await;
    assert_eq!(d.probe.rounds_spent.load(Ordering::SeqCst), n);
    driver_timer(&d, &clock, 29).await;
    assert_eq!(asked().await.len(), n, "nothing in the cooldown");
    driver_timer(&d, &clock, 1).await;
    assert_eq!(asked().await.len(), 2 * n);
    driver_timer(&d, &clock, 60).await;
    assert_eq!(d.probe.rounds_spent.load(Ordering::SeqCst), 2 * n);
    assert!(matches!(d.phase.borrow().clone(), Phase::Coverage { .. }), "no fallback");
    assert_eq!(log.count(Outcome::Failed), 0);
    driver_timer(&d, &clock, 30).await;
    let genesis = oracle.chain.hash(FROM_GENESIS);
    assert!(asked().await.contains(&(peer(1), genesis)), "the diff from genesis is asked");
    let reply = from_genesis_payload(&oracle);
    let handled = d.probe.driver_inputs().get(&InputKind::Reply).map_or(0, |c| c.1);
    let message = crate::network::InboundMessage::from(
        dashcore::network::message::NetworkMessage::MnListDiff(Box::new(
            crate::bridge::messages::mnlistdiff_from_base(&from_genesis(&oracle).1).unwrap(),
        )),
    );
    assert!(MnReply::from_inbound(&message, from_genesis_payload(&oracle)).is_none());
    assert!(d.reply(
        MnReply::from_inbound(&message.clone().with_sender(peer(2)), from_genesis_payload(&oracle))
            .unwrap()
    ));
    assert!(d.reply(MnReply::from_inbound(&message.with_sender(peer(1)), reply).unwrap()));
    until(|| d.probe.driver_inputs().get(&InputKind::Reply).map_or(0, |c| c.1) == handled + 2)
        .await;
    assert_eq!((log.count(Outcome::Obsolete), log.count(Outcome::Applied)), (1, 1));
}

/// The peers the diff from genesis to [`FROM_GENESIS`] was sent to, in order.
async fn asked_from_genesis(network: &MockNetworkManager, oracle: &CaptureRig) -> Vec<PeerRef> {
    let genesis = oracle.chain.hash(FROM_GENESIS);
    network
        .sent_on_messages()
        .into_iter()
        .filter_map(|(p, m)| match m {
            dashcore::network::message::NetworkMessage::GetMnListD(g)
                if crate::bridge::headers::block_hash_to_base(&g.block_hash) == genesis =>
            {
                Some(p)
            }
            _ => None,
        })
        .collect()
}

/// A new `cand_gen` empties the driver's pump: the new coverage engine's diff from genesis is
/// sent afresh, to another peer as the first one refuses sends, and the first peer's late reply
/// to the request sent before the change is `Obsolete`.
#[tokio::test]
async fn a_new_cand_gen_makes_a_late_reply_obsolete() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let setup = super::initial_sync::testnet(vec![low()], true);
    let tip = FROM_GENESIS + setup.llmq.h_keep();
    let (mut host, setup, mut ingress) = host_at(&h, vec![low()], tip, true).await;
    let network = Arc::new(MockNetworkManager::new());
    network.set_connected(5);
    let clock = Arc::new(StepClock::default());
    let log = MnRequestLog::default();
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        log: log.clone(),
        tie: Some(0),
    };
    let d = host.drive_on(h.clone(), setup.clone(), Some(net)).expect("a driver");
    reply(&host, &mut ingress, tip + 1, tip, true);
    assert_eq!(ran_on(&d, 1, captured(tip).hash()).await, 1);
    driver_timer(&d, &clock, 0).await;
    let oracle = super::mn_owner::oracle();
    let first = asked_from_genesis(&network, &oracle).await;
    assert_eq!(first.len(), 1, "{first:?}");
    let slow = first[0].clone();
    network.refuse_send_to(slow.addr(), true);
    let out = host.handle().replace(pack_anchor(&low())).await;
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    super::initial_sync::send(&host, low().height + 1, tip).await;
    reply(&host, &mut ingress, tip + 1, tip, true);
    assert_eq!(ran_on(&d, 2, captured(tip).hash()).await, 1);
    driver_timer(&d, &clock, 0).await;
    let again = asked_from_genesis(&network, &oracle).await;
    assert_eq!(again.len(), 2, "sent afresh: {again:?}");
    assert_ne!(again[1], slow);
    let (obsolete, applied) = (log.count(Outcome::Obsolete), log.count(Outcome::Applied));
    let handled = d.probe.driver_inputs().get(&InputKind::Reply).map_or(0, |c| c.1);
    assert!(d.reply(MnReply {
        peer: slow,
        payload: from_genesis_payload(&oracle)
    }));
    until(|| d.probe.driver_inputs().get(&InputKind::Reply).map_or(0, |c| c.1) > handled).await;
    assert_eq!(log.count(Outcome::Obsolete), obsolete + 1);
    assert_eq!(log.count(Outcome::Applied), applied);
}

/// On an anchor Established at open, a reply the driver's queue took and the driver never read
/// reaches the owner it hands over: the owner's pump correlates it (`Obsolete`, as it asked no
/// such diff), and the driver handled none (review r1 F2).
#[tokio::test(start_paused = true)]
async fn a_reply_the_driver_never_read_reaches_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (mut host, mut setup) = testnet_host_at(&h, MINED, false).await;
    assert_eq!(host.initial_sync().expect("not driven").phase(), &Phase::Established);
    let network = Arc::new(MockNetworkManager::new());
    network.set_connected(1);
    let log = MnRequestLog::default();
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::new(StepClock::default()) as Arc<dyn Clock>,
        log: log.clone(),
        tie: Some(0),
    };
    setup.config.enable_masternodes = true;
    let d = host.drive_on(h.clone(), setup, Some(net)).expect("a driver");
    let probe = Arc::clone(&d.probe);
    let from = network.peer(test_socket_address(1));
    assert!(d.reply(MnReply {
        peer: from.clone(),
        payload: from_genesis_payload(&super::mn_owner::oracle()),
    }));
    let _owner = driven_owner(d).await;
    let taken = async {
        while log.count(Outcome::Obsolete) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    assert!(tokio::time::timeout(Duration::from_secs(600), taken).await.is_ok(), "{log:?}");
    assert_eq!(probe.driver_inputs().get(&InputKind::Reply), Some(&(1, 0)));
    let obsolete = log.entries().into_iter().filter(|e| e.outcome == Outcome::Obsolete);
    assert_eq!(obsolete.map(|e| e.peer).collect::<Vec<_>>(), vec![Some(from)]);
}

fn from_genesis_payload(rig: &CaptureRig) -> MnPayload {
    MnPayload::Diff(Box::new(from_genesis(rig).1))
}

/// Advances the clock `secs`, then runs the driver's pump timer as one input.
async fn driver_timer(d: &Driver, clock: &StepClock, secs: u64) {
    clock.advance(secs);
    let handled = || d.probe.driver_inputs().get(&InputKind::Pump).map_or(0, |c| c.1);
    let before = handled();
    assert!(d.pump_event(PumpEvent::Timer));
    until(|| handled() > before).await;
}

/// The owner on an Established testnet host at [`MINED`] with a pump on one mock peer, every
/// request but the one [`Start`] keeps failed first. With [`Start::Plain`] the lists reach the
/// block below [`MINED`], and the tip slot's diff to it is sent once the peer connects; the
/// other starts hold [`MINED`]'s set, and the slot wants nothing.
struct OwnerSuite {
    _dir: tempfile::TempDir,
    _host: SpvChainHost,
    owner: MnOwner,
    network: Arc<MockNetworkManager>,
    clock: Arc<StepClock>,
    log: MnRequestLog,
    oracle: CaptureRig,
    /// The request [`Start`] keeps outstanding.
    kept: Option<MnRequest>,
}

/// Where the owner suite starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    /// Nothing outstanding.
    Plain,
    /// [`coverage_handover`] on a diff an engine opened as the owner opens it asks.
    Handover,
    /// Lists synced to the block below the capture's newest cycle and then to [`MINED`]: the
    /// engine asks the `qrinfo` for cycle 1_574_208, which the capture answers, and it is sent.
    Qrinfo,
    /// [`Start::Plain`], with the first request the engine opens with whose key sorts after the
    /// tip diff's kept: it is sent with the tip slot's diff.
    AfterTip,
}

async fn owner_suite() -> OwnerSuite {
    owner_suite_with(Start::Plain).await
}

/// A driver's pump on peer 1 whose `Coverage` key for `req` spent two rounds and is cooling,
/// with no peers left, as the owner's handover.
async fn coverage_handover(
    net: &MnNet,
    network: &MockNetworkManager,
    clock: &StepClock,
    req: MnRequest,
) -> Handover {
    network.set_connected(1);
    let mut hp = HostPump::start(net.clone(), KeyClass::Coverage).await;
    hp.pump.reconcile(vec![req.clone()], hp.now());
    for wait in [0, 30] {
        clock.advance(wait);
        hp.on(PumpEvent::Timer);
        assert!(hp.flush().await.is_empty(), "sent");
        clock.advance(60);
        hp.on(PumpEvent::Timer);
        assert!(matches!(hp.flush().await[..], [PumpOut::RoundSpent { .. }]));
    }
    assert_eq!(hp.pump.inflight()[&req.key()].round, 2);
    network.set_connected(0);
    hp.on(PumpEvent::Peers(Vec::new()));
    Handover {
        covered: None,
        ready: tokio::sync::oneshot::channel().0,
        probe: Arc::default(),
        pump: Some(hp),
    }
}

/// [`owner_suite`] from `start`.
async fn owner_suite_with(start: Start) -> OwnerSuite {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, setup) = testnet_host_at(&h, MINED, false).await;
    let oracle = super::mn_owner::oracle();
    let mut rig = CaptureRig::testnet(if start == Start::Qrinfo {
        TIP - 1
    } else {
        TIP
    });
    let plain = matches!(start, Start::Plain | Start::AfterTip);
    rig.advance(if plain {
        MINED - 1
    } else {
        MINED
    });
    rig.chain.set_tip(MINED);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
    h.commit_mn(rig.engine.take_dirty(), Commit::Buffered).unwrap();
    let handed = (start == Start::Handover).then(|| {
        let view = PinnedMnChain::new(host.pinned().expect("live"), meta(&h).anchor.1);
        let (mut opened, _) = open_mn_engine(h.as_ref(), &view).unwrap();
        opened.tip_changed(&view, &setup.llmq).expect("the host's chain reads");
        let diff = opened.requests().into_iter().find(|r| !matches!(r, MnRequest::QrInfo { .. }));
        diff.expect("a diff asked")
    });
    let network = Arc::new(MockNetworkManager::new());
    network.set_connected(0);
    let clock = Arc::new(StepClock::default());
    let log = MnRequestLog::default();
    let net = MnNet {
        network: Arc::clone(&network) as Arc<dyn crate::network::NetworkManager>,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        log: log.clone(),
        tie: Some(0),
    };
    let (handover, net) = match &handed {
        Some(req) => (Some(coverage_handover(&net, &network, &clock, req.clone()).await), None),
        None => (None, Some(net)),
    };
    let sent = network.sent_on_messages().len();
    let owner = spawn_owner(
        h.clone(),
        host.source(),
        host.subscribe(SubKind::Masternodes),
        Arc::clone(&setup.llmq),
        Arc::clone(&setup.fail),
        Phase::Established,
        handover,
        net,
    );
    host.start_subscribers().await.unwrap();
    at_gen(&owner, 1).await;
    let requests = read(&owner, |e| e.requests()).await;
    let kept = match start {
        Start::Plain => None,
        Start::Handover => handed,
        Start::Qrinfo => requests
            .iter()
            .find(|r| matches!(r, MnRequest::QrInfo { .. }) && oracle.reply(r).is_some())
            .cloned(),
        Start::AfterTip => {
            let tip = RequestKey::MnListDiff(captured(MINED).hash());
            requests.iter().find(|r| r.key() > tip).cloned()
        }
    };
    for r in requests.into_iter().filter(|r| Some(r.key()) != kept.as_ref().map(MnRequest::key)) {
        apply_input(&owner, MnPayload::Failed(r.key())).await.0.expect("a failure applies");
    }
    network.set_connected(1);
    owner
        .inputs
        .send(MnInput::Pump(PumpEvent::Peers(vec![network.peer(test_socket_address(1))])))
        .await
        .unwrap();
    assert_eq!(read(&owner, |e| e.requests()).await, Vec::from_iter(kept.clone()));
    let asked = match start {
        Start::Handover => 0,
        Start::AfterTip => 2,
        Start::Plain | Start::Qrinfo => 1,
    };
    assert_eq!(network.sent_on_messages().len(), sent + asked);
    OwnerSuite {
        _dir: dir,
        _host: host,
        owner,
        network,
        clock,
        log,
        oracle,
        kept,
    }
}

impl OwnerSuite {
    fn peer(&self, n: u8) -> PeerRef {
        self.network.peer(test_socket_address(n))
    }
    /// Advances the clock `secs`, then runs the pump timer as one owner input.
    async fn timer(&self, secs: u64) {
        self.clock.advance(secs);
        self.owner.inputs.send(MnInput::Pump(PumpEvent::Timer)).await.unwrap();
        read(&self.owner, |_| ()).await;
    }

    async fn sent(&self) -> usize {
        self.network.sent_on_messages().len()
    }

    async fn request(&self) -> Option<MnRequest> {
        read(&self.owner, |e| e.requests().into_iter().next()).await
    }

    /// A reply from `from` as one owner input.
    async fn reply(&self, from: PeerRef, payload: MnPayload) {
        let reply = MnInput::Reply(MnReply {
            peer: from,
            payload,
        });
        self.owner.inputs.send(reply).await.unwrap();
        read(&self.owner, |_| ()).await;
    }

    /// The owner's pump's tip slot, between two inputs.
    async fn slot(&self) -> TipSlot {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let read = move |p: &Pump| {
            let _ = tx.send(p.slot().clone());
        };
        self.owner.inputs.send(MnInput::ReadPump(Box::new(read))).await.unwrap();
        rx.await.expect("the owner has a pump")
    }

    /// The owner's pump's `Sent` for `key`, between two inputs.
    async fn inflight(&self, key: RequestKey) -> Option<Sent> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let read = move |p: &Pump| {
            let _ = tx.send(p.inflight().get(&key).cloned());
        };
        self.owner.inputs.send(MnInput::ReadPump(Box::new(read))).await.unwrap();
        rx.await.expect("the owner has a pump")
    }
}

/// A lookup's caller times out at its bound with one peer; the owner's pump keeps its rounds,
/// the peer recovers in the cooldown, and a later lookup reads `Found` with no new request.
#[tokio::test(start_paused = true)]
async fn the_owner_answers_a_lookup_after_its_caller_timed_out() {
    let s = owner_suite().await;
    let q = platform(&s.oracle);
    let bridge = QuorumLookupBridge::default();
    let gone = bridge.lookup(&s.owner.handle, q, Duration::from_secs(10)).await;
    assert!(gone.is_err(), "the caller times out");
    assert_eq!(s.sent().await, 1);
    let req = s.request().await.expect("asked");
    s.timer(60).await;
    s.timer(29).await;
    assert_eq!(s.sent().await, 1, "nothing in the cooldown");
    s.timer(1).await;
    assert_eq!(s.sent().await, 2);
    let reply = payload(&s.oracle, &req).expect("captured");
    s.owner
        .inputs
        .send(MnInput::Reply(MnReply {
            peer: s.peer(1),
            payload: reply,
        }))
        .await
        .unwrap();
    assert_eq!(s.request().await, None);
    let found = bridge.lookup(&s.owner.handle, q, Duration::from_secs(10)).await;
    assert!(found.is_ok(), "{found:?}");
    assert_eq!(s.sent().await, 2, "no new request");
    assert_eq!((s.log.count(Outcome::Applied), s.log.count(Outcome::Failed)), (1, 0));
}

/// A9's slow first peer, behind the client's lookup, with two peers: the first is silent past its
/// deadline. The first query reads `unavailable` at its 10 s bound; the pump fails over to the
/// second peer, whose reply applies; the next query reads `Found` with no new request.
#[tokio::test(start_paused = true)]
async fn slow_first_peer() {
    let s = owner_suite().await;
    s.connect(2).await;
    assert_eq!(s.sent_to().await, vec![s.peer(1)]);
    let q = platform(&s.oracle);
    let queries = MnQueries::default();
    queries.link(&s.owner.handle);
    let start = tokio::time::Instant::now();
    let first = quorum_at_height(&queries, q).await;
    assert!(matches!(first, Err(SpvError::QuorumUnavailable(m)) if m.starts_with("unavailable")));
    assert_eq!(start.elapsed(), Duration::from_secs(10), "at its bound");
    assert_eq!(s.sent_to().await, vec![s.peer(1)], "the first peer is still within its deadline");
    let req = s.request().await.expect("asked");
    s.timer(DIFF_DEADLINE.as_secs()).await;
    assert_eq!(s.sent_to().await, vec![s.peer(1), s.peer(2)], "failed over to the second peer");
    s.reply(s.peer(2), payload(&s.oracle, &req).expect("captured")).await;
    assert_eq!(s.request().await, None);
    let found = quorum_at_height(&queries, q).await.expect("found");
    assert_eq!(found.quorum_entry.quorum_hash.to_byte_array(), *q.quorum_hash.as_bytes());
    assert_eq!(s.sent().await, 2, "no new request");
    assert_eq!((s.log.count(Outcome::Timeout), s.log.count(Outcome::Applied)), (1, 1));
    assert!(s.network.banned_peers().await.is_empty() && s.network.misbehaved().is_empty());
}

/// Through the owner, every attempt failing ends in exactly one `request_failed`, after two
/// rounds; the lookup then reads `Unavailable`. The key was the tip's diff, so the tip slot is
/// `Exhausted` and nothing is sent until its restart 60 s later.
#[tokio::test]
async fn the_owner_fails_a_key_after_two_spent_rounds() {
    let s = owner_suite().await;
    let q = platform(&s.oracle);
    let (resolved, _) = s.owner.handle.resolve(q, false).await.expect("runs");
    assert!(matches!(resolved, Resolved::Asked { .. }), "{resolved:?}");
    assert_eq!(s.sent().await, 1);
    s.timer(60).await;
    s.timer(30).await;
    assert_eq!(s.sent().await, 2);
    s.timer(60).await;
    assert_eq!(s.request().await, None, "request_failed dropped it");
    assert_eq!(s.log.count(Outcome::Failed), 1);
    assert!(matches!(s.slot().await, TipSlot::Exhausted { .. }));
    s.timer(59).await;
    assert_eq!(s.sent().await, 2);
    assert_eq!(s.log.count(Outcome::Failed), 1);
    let (resolved, _) = s.owner.handle.resolve(q, false).await.expect("runs");
    assert!(
        matches!(
            &resolved,
            Resolved::Answer {
                lookup: Lookup::Unavailable,
                ..
            }
        ),
        "{resolved:?}"
    );
    s.timer(1).await;
    assert_eq!(s.sent().await, 3, "the tip slot's restart");
    assert!(matches!(s.slot().await, TipSlot::InFlight(sent) if sent.class == KeyClass::Tip));
}

/// Through the owner, the engine's tip key reported failed with the tip not held starts the tip
/// slot `Exhausted`, with nothing sent.
#[tokio::test]
async fn a_failed_engine_tip_key_exhausts_the_owners_tip_slot() {
    let s = owner_suite().await;
    let q = platform(&s.oracle);
    let (resolved, _) = s.owner.handle.resolve(q, false).await.expect("runs");
    assert!(matches!(resolved, Resolved::Asked { .. }), "{resolved:?}");
    let req = s.request().await.expect("asked");
    assert_eq!(s.sent().await, 1, "the slot's send, taken over");
    assert_eq!(s.slot().await, TipSlot::Idle);
    apply_input(&s.owner, MnPayload::Failed(req.key())).await.0.expect("a failure applies");
    assert!(matches!(s.slot().await, TipSlot::Exhausted { .. }));
    assert_eq!(s.sent().await, 1, "nothing sent");
}

/// Through the owner, two engine keys give up in one pass, the tip's diff first in the pass
/// order: each is reported with `request_failed` exactly once, and the tip slot is `Exhausted`
/// for the tip, with no tip send.
#[tokio::test]
async fn two_engine_keys_failing_in_one_pass_exhaust_the_owners_tip_slot() {
    let s = owner_suite_with(Start::AfterTip).await;
    let other = s.kept.as_ref().expect("a key after the tip's").key();
    let q = platform(&s.oracle);
    let (resolved, _) = s.owner.handle.resolve(q, false).await.expect("runs");
    assert!(matches!(resolved, Resolved::Asked { .. }), "{resolved:?}");
    let tip = captured(MINED).hash();
    let keys: BTreeSet<_> =
        read(&s.owner, |e| e.requests()).await.iter().map(|r| r.key()).collect();
    assert_eq!(Vec::from_iter(keys), vec![RequestKey::MnListDiff(tip), other], "the pass order");
    assert_eq!(s.sent().await, 2, "the slot's send, taken over, and the other key's");
    s.timer(60).await;
    s.timer(30).await;
    assert_eq!(s.sent().await, 4);
    s.timer(60).await;
    assert_eq!(s.request().await, None, "request_failed dropped both");
    assert_eq!(*s.owner.probe.failed.lock(), vec![RequestKey::MnListDiff(tip), other]);
    match s.slot().await {
        TipSlot::Exhausted {
            target,
            ..
        } => assert_eq!(target, tip),
        slot => panic!("not exhausted: {slot:?}"),
    }
    assert_eq!(s.sent().await, 4, "no tip send");
    s.timer(59).await;
    assert_eq!(s.sent().await, 4, "nothing before the restart");
}

/// A coverage key that spent two rounds before the handover moves to the owner as `Engine`
/// with one round left: after its cooldown it is sent again, and when that round is spent the
/// owner calls `request_failed` once. Nothing is sent after.
#[tokio::test]
async fn a_handed_over_key_with_spent_rounds_ends_in_one_request_failed() {
    let s = owner_suite_with(Start::Handover).await;
    assert_eq!(s.request().await, s.kept);
    assert_eq!(s.sent().await, 2);
    s.timer(29).await;
    assert_eq!(s.sent().await, 2, "nothing in the cooldown");
    s.timer(1).await;
    assert_eq!(s.sent().await, 3, "its last round");
    s.timer(60).await;
    assert_eq!(s.request().await, None, "request_failed dropped it");
    assert_eq!((s.log.count(Outcome::RoundSpent), s.log.count(Outcome::Failed)), (3, 1));
    for _ in 0..3 {
        s.timer(90).await;
    }
    assert_eq!(s.sent().await, 3);
    assert_eq!(s.log.count(Outcome::Failed), 1);
}

/// A reply the owner's pump did not ask for is dropped with no engine call.
#[tokio::test]
async fn the_owner_drops_an_uncorrelated_reply() {
    let s = owner_suite().await;
    let gen = s.owner.handle.status.borrow().gen;
    s.owner
        .inputs
        .send(MnInput::Reply(MnReply {
            peer: s.peer(1),
            payload: diff(&s.oracle, MINED - 1),
        }))
        .await
        .unwrap();
    read(&s.owner, |_| ()).await;
    assert_eq!(s.owner.handle.status.borrow().gen, gen, "no engine call");
    assert_eq!(s.log.count(Outcome::Obsolete), 1);
}

/// One peer: a key's first attempt timed out, and at the end of its cooldown, before any timer,
/// the late reply comes in and is refused for its payload (`QuorumsRoot`). The refusal spends
/// only the attempt that received it, which had already failed: the next attempt is in flight
/// to the peer with its full deadline, and the key does not reach `request_failed`.
#[tokio::test]
async fn a_late_refusal_at_the_cooldown_end_leaves_the_next_attempt_in_flight() {
    let s = owner_suite().await;
    let (resolved, _) = s.owner.handle.resolve(platform(&s.oracle), false).await.expect("runs");
    assert!(matches!(resolved, Resolved::Asked { .. }), "{resolved:?}");
    let req = s.request().await.expect("asked");
    let key = req.key();
    s.timer(60).await;
    assert_eq!(
        s.inflight(key).await.and_then(|sent| sent.cooldown_until),
        Some(s.clock.steady() + COOLDOWN)
    );
    let Some(MnPayload::Diff(d)) = payload(&s.oracle, &req) else {
        panic!("a captured diff")
    };
    let refused = bad_quorums_root(&d);
    s.clock.advance(30);
    s.reply(s.peer(1), refused).await;
    assert_eq!(s.log.count(Outcome::Payload), 1, "refused for its payload");
    assert!(s.network.banned_peers().await.is_empty(), "reported with no ban");
    assert_eq!(s.request().await, Some(req), "no request_failed");
    assert_eq!(s.log.count(Outcome::Failed), 0);
    assert_eq!(s.sent().await, 2, "the next attempt is sent");
    let sent = s.inflight(key).await.expect("in flight");
    assert_eq!(sent.peer, Some(s.peer(1)));
    assert_eq!(sent.deadline, Some(s.clock.steady() + DIFF_DEADLINE), "its full deadline");
    assert_eq!((sent.tried.len(), sent.round, sent.attempts), (0, 1, 2));
    assert_eq!((s.log.count(Outcome::Timeout), s.log.count(Outcome::RoundSpent)), (1, 1));
    s.timer(59).await;
    assert_eq!(s.log.count(Outcome::Failed), 0);
    s.timer(1).await;
    assert_eq!(s.log.count(Outcome::Failed), 1, "the second round's end");
}

/// Core's `qrinfo` for `req` with its H − C row changed in every bit. No root commits to rows,
/// so it is accepted, and the commitments it feeds are disputed: the engine asks the same key
/// again.
fn wrong_row(oracle: &CaptureRig, req: &MnRequest) -> MnPayload {
    let Some(MnPayload::QrInfo(p)) = payload(oracle, req) else {
        panic!("a captured qrinfo")
    };
    let q: dash_p2p_core::QrInfo = (**p).clone();
    let row = q.snapshot_h_c();
    let bits = row.active_quorum_members();
    let mut data: Vec<u8> = bits.data().iter().map(|b| b ^ 0xff).collect();
    let last = bits.num_bits() % 8;
    if last != 0 {
        *data.last_mut().expect("a byte") &= (1u8 << last) - 1;
    }
    let bits = dash_primitives::DynBitset::new(bits.num_bits(), data).expect("the row's bits");
    let row =
        dash_p2p_core::QuorumSnapshot::new(row.skip_list_mode(), bits, row.skip_list().clone());
    let q = dash_p2p_core::QrInfo::new(
        row,
        q.snapshot_h_2c().clone(),
        q.snapshot_h_3c().clone(),
        q.diff_tip().clone(),
        q.diff_h().clone(),
        q.diff_h_c().clone(),
        q.diff_h_2c().clone(),
        q.diff_h_3c().clone(),
        q.cycle_h_4c().clone(),
        q.last_commitment_per_index().clone(),
        q.quorum_snapshot_list().clone(),
        q.mn_list_diff_list().clone(),
    );
    MnPayload::QrInfo(Box::new(P2pQrInfo::new(q).expect("the side-car builds")))
}

/// The disputed-row reply to the suite's `qrinfo` from peer 1 is applied, and the engine asks
/// the same request again: the follow-up is in flight to peer 1 with a fresh budget and its
/// first deadline, with no further engine input.
async fn the_follow_up_is_in_flight(s: &OwnerSuite) {
    let req = s.kept.clone().expect("the qrinfo");
    s.reply(s.peer(1), wrong_row(&s.oracle, &req)).await;
    assert_eq!(s.log.count(Outcome::Applied), 1);
    let wanted = req.clone();
    assert!(read(&s.owner, move |e| e.requests().contains(&wanted)).await, "asked again");
    let sent = s.inflight(req.key()).await.expect("the follow-up is in flight");
    assert_eq!(sent.peer, Some(s.peer(1)));
    let first = Duration::from_secs(QRINFO_DEADLINES[0]);
    assert_eq!(sent.deadline, Some(s.clock.steady() + first));
    assert_eq!((sent.round, sent.attempts, sent.cooldown_until), (0, 1, None));
    assert_eq!(s.sent().await, 2);
}

/// An accepted on-time `qrinfo` after which the engine asks the same key again leaves the
/// follow-up in flight.
#[tokio::test]
async fn an_accepted_reply_asked_again_stays_in_flight() {
    let s = owner_suite_with(Start::Qrinfo).await;
    let key = s.kept.as_ref().expect("the qrinfo").key();
    assert_eq!(s.inflight(key).await.and_then(|sent| sent.peer), Some(s.peer(1)));
    the_follow_up_is_in_flight(&s).await;
}

/// The same with the reply late: the attempt timed out, and the reply is accepted in the
/// cooldown.
#[tokio::test]
async fn a_late_reply_accepted_in_the_cooldown_and_asked_again_stays_in_flight() {
    let s = owner_suite_with(Start::Qrinfo).await;
    let key = s.kept.as_ref().expect("the qrinfo").key();
    s.timer(QRINFO_DEADLINES[0]).await;
    let cooling = s.inflight(key).await.expect("cooling");
    assert_eq!((cooling.peer, cooling.cooldown_until), (None, Some(s.clock.steady() + COOLDOWN)));
    s.clock.advance(5);
    the_follow_up_is_in_flight(&s).await;
}

impl OwnerSuite {
    /// The peers `1..=n` connected, as one owner input.
    async fn connect(&self, n: u8) {
        self.network.set_connected(u32::from(n));
        let peers = (1..=n).map(|n| self.network.peer(test_socket_address(n))).collect();
        self.owner.inputs.send(MnInput::Pump(PumpEvent::Peers(peers))).await.unwrap();
        read(&self.owner, |_| ()).await;
    }

    /// The peers each request was sent to, in order.
    async fn sent_to(&self) -> Vec<PeerRef> {
        self.network.sent_on_messages().into_iter().map(|(p, _)| p).collect()
    }

    /// The owner's pump's peers, between two inputs.
    async fn pump_peers(&self) -> Vec<PeerRef> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let read = move |p: &Pump| {
            let _ = tx.send(p.peers().to_vec());
        };
        self.owner.inputs.send(MnInput::ReadPump(Box::new(read))).await.unwrap();
        rx.await.expect("the owner has a pump")
    }

    /// The peers the owner's pump notes as having answered `key`.
    async fn answered(&self, key: RequestKey) -> Vec<PeerRef> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let read = move |p: &Pump| {
            let _ = tx.send(p.answered().get(&key).cloned().unwrap_or_default());
        };
        self.owner.inputs.send(MnInput::ReadPump(Box::new(read))).await.unwrap();
        rx.await.expect("the owner has a pump")
    }

    /// `from`'s disputed-row reply to the suite's `qrinfo`, then the follow-up's `Sent`: asked
    /// again at once, with its first deadline, no round spent and no cooldown.
    async fn disputed_by(&self, from: PeerRef) -> Sent {
        let req = self.kept.clone().expect("the qrinfo");
        let applied = self.log.count(Outcome::Applied);
        self.reply(from, wrong_row(&self.oracle, &req)).await;
        assert_eq!(self.log.count(Outcome::Applied), applied + 1);
        let sent = self.inflight(req.key()).await.expect("asked again");
        let first = Duration::from_secs(QRINFO_DEADLINES[0]);
        assert_eq!(sent.deadline, Some(self.clock.steady() + first));
        assert_eq!((sent.round, sent.attempts, sent.cooldown_until), (0, 1, None));
        assert!(sent.tried.is_empty());
        sent
    }
}

/// Two peers: the first answers the `qrinfo` with rows the engine disputes, and the engine's
/// request for it again goes to the second peer, whose reply then applies.
#[tokio::test]
async fn a_qrinfo_asked_again_after_disputed_rows_goes_to_the_other_peer() {
    let s = owner_suite_with(Start::Qrinfo).await;
    let req = s.kept.clone().expect("the qrinfo");
    s.connect(2).await;
    assert_eq!(s.sent_to().await, vec![s.peer(1)]);
    let sent = s.disputed_by(s.peer(1)).await;
    assert_eq!(sent.peer, Some(s.peer(2)), "the peer that answered is not asked again");
    assert_eq!(s.sent_to().await, vec![s.peer(1), s.peer(2)]);
    assert_eq!(s.answered(req.key()).await, vec![s.peer(1)]);
    s.reply(s.peer(2), payload(&s.oracle, &req).expect("captured")).await;
    assert_eq!(s.log.count(Outcome::Applied), 2);
    let wanted = req.clone();
    assert!(!read(&s.owner, move |e| e.requests().contains(&wanted)).await, "answered");
    assert_eq!(s.inflight(req.key()).await, None);
    assert!(s.answered(req.key()).await.is_empty(), "forgotten once not wanted");
    assert!(s.network.banned_peers().await.is_empty() && s.network.misbehaved().is_empty());
}

/// One peer: each request for the `qrinfo` again after disputed rows goes to that peer at once,
/// with no round spent and no cooldown, until the engine ends the commitments disputed.
#[tokio::test]
async fn a_qrinfo_asked_again_on_one_peer_goes_to_it_at_once() {
    let s = owner_suite_with(Start::Qrinfo).await;
    let req = s.kept.clone().expect("the qrinfo");
    for _ in 0..2 {
        assert_eq!(s.disputed_by(s.peer(1)).await.peer, Some(s.peer(1)));
    }
    assert_eq!(s.sent_to().await, vec![s.peer(1); 3]);
    assert_eq!(s.answered(req.key()).await, vec![s.peer(1)]);
    s.reply(s.peer(1), wrong_row(&s.oracle, &req)).await;
    assert_eq!(s.log.count(Outcome::Applied), 3);
    assert_eq!(s.request().await, None, "the retries are spent");
    assert_eq!(s.sent().await, 3);
    assert_eq!((s.log.count(Outcome::RoundSpent), s.log.count(Outcome::Failed)), (0, 0));
    assert!(s.answered(req.key()).await.is_empty());
}

/// Three peers: each of the engine's two requests for the `qrinfo` again goes to a peer that
/// has not answered it yet.
#[tokio::test]
async fn two_retries_on_three_peers_each_go_to_a_peer_that_has_not_answered() {
    let s = owner_suite_with(Start::Qrinfo).await;
    let req = s.kept.clone().expect("the qrinfo");
    s.connect(3).await;
    assert_eq!(s.disputed_by(s.peer(1)).await.peer, Some(s.peer(3)));
    assert_eq!(s.disputed_by(s.peer(3)).await.peer, Some(s.peer(2)));
    assert_eq!(s.answered(req.key()).await, vec![s.peer(1), s.peer(3)]);
    assert_eq!(s.sent_to().await, vec![s.peer(1), s.peer(3), s.peer(2)]);
    s.reply(s.peer(2), wrong_row(&s.oracle, &req)).await;
    assert_eq!(s.request().await, None, "the retries are spent");
    assert_eq!(s.sent().await, 3);
}

/// Three peers. Peer 3's connection drops and a new one is made, and the owner has read no peer
/// event, as while replies are queued ahead of it. The tip diff times out on peer 1 and is handed
/// to the dropped connection. That send fails, the pump takes the connected peers, and the diff
/// goes out on peer 2.
#[tokio::test]
async fn a_failed_send_gives_the_owners_pump_the_connected_peers() {
    let s = owner_suite().await;
    s.connect(3).await;
    let dropped = s.peer(3);
    s.network.set_connected(2);
    s.network.set_connected(3);
    assert_ne!(s.peer(3), dropped, "a new connection");
    let handed = s.log.sent_count();
    s.timer(DIFF_DEADLINE.as_secs()).await;
    assert_eq!(s.log.sent_count(), handed + 2, "handed to the dropped connection, then to peer 2");
    assert_eq!(s.sent_to().await, vec![s.peer(1), s.peer(2)]);
    assert_eq!(s.pump_peers().await, vec![s.peer(1), s.peer(2), s.peer(3)]);
    assert!(s.network.banned_peers().await.is_empty() && s.network.misbehaved().is_empty());
}

/// Equally loaded peers are picked by the pump's `tie`, not by address: two picks start on
/// different peers, and the least loaded peer still comes first. Pumps built for the client
/// do not all start on the same peer.
#[test]
fn equally_loaded_peers_are_not_picked_by_address() {
    let now = Instant::now();
    let first = |pump: &mut Pump| {
        pump.peers_updated(vec![peer(1), peer(2)], now);
        pump.reconcile(vec![made_up(1), made_up(2)], now);
        sends(&iter::from_fn(|| pump.take()).collect::<Vec<_>>())
    };
    let picks: Vec<_> = (0..2)
        .map(|tie| {
            let mut pump = Pump::new(KeyClass::Engine);
            pump.set_tie(tie);
            first(&mut pump)
        })
        .collect();
    let (one, two) = (made_up(1).key(), made_up(2).key());
    assert_eq!(picks[0], vec![(peer(1), one), (peer(2), two)]);
    assert_eq!(picks[1], vec![(peer(2), one), (peer(1), two)], "the least loaded next");
    let firsts: BTreeSet<_> =
        (0..64).map(|_| first(&mut Pump::new(KeyClass::Engine))[0].0.conn()).collect();
    assert_eq!(firsts.len(), 2, "{firsts:?}");
}

/// A key asked again in a later engine call than the reply that answered it goes to another
/// equally loaded peer, not the one that answered.
#[test]
fn a_reask_in_a_later_engine_call_goes_to_another_tied_peer() {
    let now = Instant::now();
    let mut pump = Pump::new(KeyClass::Engine);
    pump.set_tie(0);
    pump.peers_updated(vec![peer(1), peer(2)], now);
    let req = made_up(1);
    let outs = |pump: &mut Pump| sends(&iter::from_fn(|| pump.take()).collect::<Vec<_>>());
    pump.reconcile(vec![req.clone()], now);
    assert_eq!(outs(&mut pump), vec![(peer(1), req.key())]);
    let c = Correlated {
        key: req.key(),
        req: req.clone(),
    };
    pump.outcome(&c, peer(1), Ok(()), now);
    pump.reconcile(Vec::new(), now);
    pump.reconcile(vec![req.clone()], now);
    assert_eq!(outs(&mut pump), vec![(peer(2), req.key())]);
}

/// The peers that answered a key are forgotten once it is no longer wanted: asked again later,
/// it may go to the same peer.
#[test]
fn the_answering_peers_are_forgotten_once_the_key_is_not_wanted() {
    let (rig, key) = lookup_rig();
    let mut b = Bench::new(rig, KeyClass::Engine, &[1, 2]);
    let req = b.request(key);
    assert_eq!(sends(&b.want(vec![req.clone()])), vec![(peer(1), key)]);
    let reply = b.core(key);
    assert_eq!(b.reply(peer(1), &reply), Some(Ok(())));
    assert_eq!(sends(&b.outs()), vec![(peer(2), key)], "still wanted: the other peer");
    assert_eq!(b.pump.answered()[&key], vec![peer(1)]);
    assert!(b.want(Vec::new()).is_empty());
    assert!(b.pump.answered().is_empty());
    assert_eq!(sends(&b.want(vec![req])), vec![(peer(1), key)]);
}

// ---- the tip slot's send order ----------------------------------------------------------------

/// A pump of `class` on peers `1..=peers` with `engine` made-up engine keys wanted: the keys
/// sent on its first pass, and the tip diff's key when the pass has a tip view.
fn first_pass(class: KeyClass, peers: u8, engine: u16, tip: bool) -> (Vec<RequestKey>, RequestKey) {
    let now = Instant::now();
    let mut pump = Pump::new(class);
    pump.set_tie(0);
    pump.peers_updated((1..=peers).map(peer).collect(), now);
    let want = made_up(1_000);
    let MnRequest::MnListDiff {
        target,
        ..
    } = want
    else {
        unreachable!("a getmnlistd")
    };
    let view = tip.then(|| TipView {
        tip: target,
        want: Some(want.clone()),
        left: false,
    });
    pump.reconcile_tip((0..engine).map(made_up).collect(), view, now);
    let outs: Vec<_> = iter::from_fn(|| pump.take()).collect();
    (sends(&outs).into_iter().map(|(_, key)| key).collect(), want.key())
}

/// 3 peers, 13 engine keys and the tip diff wanted: the first pass sends the tip diff, and 11
/// engine keys in their order, 12 in all under the per-peer cap.
#[test]
fn the_tip_diff_takes_the_first_free_peer_on_three_peers() {
    let (sent, tip) = first_pass(KeyClass::Engine, 3, 13, true);
    let engine: Vec<_> = (0..11).map(|n| made_up(n).key()).collect();
    assert_eq!(sent.len(), 12, "{sent:?}");
    assert_eq!(sent[0], tip, "the tip diff is sent first");
    assert_eq!(sent[1..], engine[..], "the engine keys in their order");
}

/// 6 peers, 21 engine keys and the tip diff wanted: the tip diff is among the 20 in flight.
#[test]
fn the_tip_diff_is_among_the_twenty_in_flight_on_six_peers() {
    let (sent, tip) = first_pass(KeyClass::Engine, 6, 21, true);
    assert_eq!(sent.len(), 20, "{sent:?}");
    assert!(sent.contains(&tip), "{sent:?}");
    let engine: Vec<_> = (0..19).map(|n| made_up(n).key()).collect();
    assert_eq!(sent[1..], engine[..], "the engine keys in their order");
}

/// A Coverage pump, reconciled with no tip view as the driver does, sends the first 12 engine
/// keys in their order on 3 peers, and its tip slot owes nothing.
#[test]
fn a_coverage_pass_sends_the_engine_keys_in_their_order() {
    let (sent, _) = first_pass(KeyClass::Coverage, 3, 13, false);
    let engine: Vec<_> = (0..12).map(|n| made_up(n).key()).collect();
    assert_eq!(sent, engine);
    let mut pump = Pump::new(KeyClass::Coverage);
    let now = Instant::now();
    pump.peers_updated((1..=3).map(peer).collect(), now);
    pump.reconcile((0..13).map(made_up).collect(), now);
    assert!(!pump.tip_owed());
    assert_eq!(pump.slot(), &TipSlot::Idle);
}
