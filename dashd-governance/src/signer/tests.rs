//! The signer's steps on the serial executor and the fake chain, with masternodes
//! `testkit::numbered(1..=3)`; this node is number 1.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dash_dml::{MnList, StoreError, testkit};
use dash_governance::GovParams;
use dash_governance::manager::{Effects, GovClock, Manager, StoreState};
use dash_governance::object::{self, PROPOSAL, TRIGGER};
use dash_governance::rate::{LastObjectRecord, RateCheckBuffer};
use dash_governance::strings::hash_hex;
use dash_governance::tally::{ObjectState, VoteInstance, outpoint_key};
use dash_governance::trigger::nearest_superblock_heights;
use dash_governance::vote::{OUTCOME_NO, OUTCOME_YES, SIGNAL_FUNDING};
use dash_primitives::{BlockHash, GovObject};
use dash_types::Numeric as _;

use dash_governance::signer::FundingTriggerVote;

use super::{GovSigner, SIGN_BASIC_ASSERT};
use crate::exec::fakes::{ExecEvent, FakeChain, FakeEnv, NoNotify, RecordingSink, SerialExec};
use crate::handle::GovernanceHandle;
use crate::operator::label::LabelOperator;
use crate::tests::{
    Event, FakeIndex, clock, logged, operator_key, params, proposal, take_events,
    three_masternodes, trigger,
};

type Handle = GovernanceHandle<Arc<SerialExec>>;

struct Rig {
    exec: Arc<SerialExec>,
    env: Arc<FakeEnv>,
    sink: Arc<RecordingSink>,
    handle: Arc<Handle>,
    operator: Arc<LabelOperator>,
    signer: GovSigner<Arc<SerialExec>>,
    /// The approved proposal's hash.
    proposal: [u8; 32],
    p: GovParams,
}

fn pro_tx(n: u32) -> [u8; 32] {
    *testkit::numbered(n).pro_tx_hash.as_bytes()
}

/// A superblock height past the start, and its first maturity-window tip.
fn superblock() -> (i32, i32) {
    let p = params();
    let (_, next) = nearest_superblock_heights(p.superblock_start(), &p);
    let sb = next + p.superblock_cycle();
    (sb, sb - p.superblock_maturity_window())
}

fn funding(outcome: i32) -> BTreeMap<i32, VoteInstance> {
    BTreeMap::from([(
        SIGNAL_FUNDING,
        VoteInstance {
            outcome,
            last_update: 0,
            creation_time: 0,
        },
    )])
}

/// The manager loaded with one proposal that masternode 2 voted YES-FUNDING, the cached height
/// at `height - 1`, and this node's operator READY, synced, the first payee.
fn rig(height: i32) -> Rig {
    rig_with(height, |_| {})
}

fn rig_with(height: i32, extra: impl FnOnce(&mut StoreState)) -> Rig {
    let p = params();
    let list = three_masternodes();
    let mut chain = FakeChain::new(u32::try_from(height).expect("height"), list);
    chain.payee = Ok(Some(pro_tx(1)));
    let exec = Arc::new(SerialExec::new(chain));
    let env = Arc::new(FakeEnv::new(clock()));
    let sink = Arc::new(RecordingSink::default());
    let handle = GovernanceHandle::new(
        Manager::new(),
        Arc::clone(&exec),
        env.clone(),
        sink.clone(),
        Arc::new(FakeIndex::default()),
        Arc::new(NoNotify),
        p.clone(),
    );
    let (obj, _) = proposal(1);
    let hash = object::hash(&obj);
    let mut state = ObjectState::new(PROPOSAL, hash);
    state.current.insert(outpoint_key(&testkit::numbered(2).collateral), funding(OUTCOME_YES));
    let mut store = StoreState::default();
    store.objects.insert(hash, (obj, state));
    extra(&mut store);
    {
        let mut m = handle.state_for_test();
        m.import_state(store);
        m.init_on_load(&clock(), &p);
    }
    handle.tip(height - 1).wait().expect("the tip ran");
    sink.take();
    let operator = Arc::new(LabelOperator::with_key(operator_key(1)));
    operator.set_identity(Some((pro_tx(1), testkit::numbered(1).collateral)));
    let signer = GovSigner::new(Arc::clone(&handle), operator.clone());
    take_events();
    Rig {
        exec,
        env,
        sink,
        handle,
        operator,
        signer,
        proposal: hash,
        p,
    }
}

impl Rig {
    /// The tip's command, its effects and its log lines.
    fn tip(&self, height: i32) -> (Vec<Effects>, Vec<String>) {
        let (done, lines) = logged(|| self.signer.updated_block_tip(height));
        assert_eq!(done, Some(()));
        (self.sink.take(), lines.into_iter().map(|(_, line)| line).collect())
    }

    fn manager<R>(&self, f: impl FnOnce(&Manager) -> R) -> R {
        self.handle.read(f)
    }

    /// The stored triggers signed by this node.
    fn ours(&self) -> Vec<GovObject> {
        let ours = testkit::numbered(1).collateral;
        self.manager(|m| {
            m.objects()
                .keys()
                .filter_map(|h| m.find_by_hash_for_test(h))
                .filter(|o| object::object_type(o) == TRIGGER && o.masternode_outpoint() == ours)
                .collect()
        })
    }

    fn admit(&self, obj: GovObject) -> [u8; 32] {
        let admitted = self.handle.admit(obj).wait().expect("admitted");
        assert!(admitted.outcome.held, "{admitted:?}");
        admitted.outcome.hash
    }

    fn our_votes(&self, hash: &[u8; 32]) -> Option<BTreeMap<i32, VoteInstance>> {
        let ours = testkit::numbered(1).collateral;
        self.manager(|m| m.current_mn_votes(hash, &ours).cloned())
    }

    fn fatal(&self) -> Vec<String> {
        self.exec.chain().fatal.borrow().clone()
    }

    fn asserted(&self) -> Vec<String> {
        self.exec.chain().asserted.borrow().clone()
    }
}

trait FindForTest {
    fn find_by_hash_for_test(&self, hash: &[u8; 32]) -> Option<GovObject>;
}

impl FindForTest for Manager {
    fn find_by_hash_for_test(&self, hash: &[u8; 32]) -> Option<GovObject> {
        self.all_newer_than(0, false).into_iter().find(|o| object::hash(o) == *hash).cloned()
    }
}

/// A trigger paying the rig's proposal at `sb`, signed by masternode `n`: the same data as this
/// node's plan.
fn identical(n: u32, sb: i32, r: &Rig) -> GovObject {
    trigger(n, r.proposal, sb)
}

fn has(lines: &[String], text: &str) -> bool {
    lines.iter().any(|l| l == text)
}

/// The first window tip, with this node the first payee: the trigger is built, signed, checked,
/// added and announced, then voted YES; the objects go out before the votes, all in one command
/// under one lock, with one clock read right before the plan.
// Core: governance/signing.cpp:325-338, :122-180, :217-229; governance/governance.cpp:485, :491
#[test]
fn the_first_payee_creates_its_trigger_and_votes_yes() {
    let (sb, h) = superblock();
    let r = rig(h);
    let commands = r.exec.log().len();
    let (effects, lines) = r.tip(h);
    let events = take_events();
    let ours = r.ours();
    assert_eq!(ours.len(), 1);
    let hash = object::hash(&ours[0]);
    assert_eq!(ours[0].time(), clock().adjusted);
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].relay_objects, [hash]);
    assert_eq!(effects[0].relay_votes.len(), 1);
    assert_eq!(effects[0].sync_bumps, ["CGovernanceManager::AddGovernanceObject"]);
    assert_eq!(r.our_votes(&hash).expect("voted")[&SIGNAL_FUNDING].outcome, OUTCOME_YES);
    let voted = r.signer.voted_yes().expect("voted yes");
    assert_eq!((voted.hash, voted.superblock_height), (hash, sb));
    let yes = format!(
        "VoteGovernanceTriggers -- Voting YES-FUNDING for new trigger:{} success",
        hash_hex(&hash)
    );
    let skip = format!(
        "VoteGovernanceTriggers -- Not voting NO-FUNDING for trigger:{}, we voted yes for it already",
        hash_hex(&hash)
    );
    assert_eq!(lines, [yes, skip]);
    assert_eq!(r.exec.log()[commands..], [ExecEvent::Enter(2), ExecEvent::Exit(2)]);
    let locks = events.iter().filter(|e| matches!(e, Event::Lock(_))).count();
    assert_eq!(locks, 1);
    let unlock = events.iter().position(|e| *e == Event::Unlock).expect("released");
    let submit = events.iter().position(|e| *e == Event::Submit);
    assert!(submit.is_none_or(|s| s > unlock));
    assert_eq!(r.operator.signed().len(), 2);

    // The next tip: voted-yes stops the plan; nothing new is signed.
    let (effects, lines) = r.tip(h + 1);
    assert_eq!(r.operator.signed().len(), 2);
    assert!(effects[0].relay_objects.is_empty() && effects[0].relay_votes.is_empty());
    assert_eq!(lines.len(), 1);
}

/// The clock the command reads is the env's when the plan runs, and it is read once.
#[test]
fn one_clock_read_serves_the_command() {
    let (_, h) = superblock();
    let r = rig(h);
    let later = GovClock::new(clock().now + 5, clock().adjusted + 7);
    r.env.set(later, true, true);
    r.tip(h);
    let ours = r.ours();
    assert_eq!(ours[0].time(), later.adjusted);
    let vote_time =
        r.our_votes(&object::hash(&ours[0])).expect("voted")[&SIGNAL_FUNDING].creation_time;
    assert_eq!(vote_time, later.adjusted);
}

/// An identical trigger already stored is voted YES instead; nothing of ours is built or signed
/// but the vote.
// Core: governance/signing.cpp:130-135
#[test]
fn an_identical_trigger_is_supported_instead() {
    let (sb, h) = superblock();
    let r = rig(h);
    let theirs = r.admit(identical(2, sb, &r));
    r.tip(h);
    assert!(r.ours().is_empty());
    assert_eq!(r.operator.signed().len(), 1);
    assert_eq!(r.our_votes(&theirs).expect("voted")[&SIGNAL_FUNDING].outcome, OUTCOME_YES);
    assert_eq!(r.signer.voted_yes().map(|v| v.hash), Some(theirs));
}

/// Not the first payee, an empty projection, or a list Core could not read: no trigger, and the
/// votes still run (the NO deadline here).
// Core: governance/signing.cpp:138-162, :232-237
#[test]
fn no_trigger_still_runs_the_votes() {
    let (sb, h) = superblock();
    let cases = [
        (
            Ok(Some(pro_tx(2))),
            "CreateGovernanceTrigger -- we are not the payee, skipping".to_owned(),
        ),
        (Ok(None), "CreateGovernanceTrigger -- payee list is empty".to_owned()),
        (
            Err(StoreError::ListUnavailable(BlockHash::from_lendian([7; 32]))),
            format!(
                "CreateGovernanceTrigger -- masternode list unavailable: {}",
                StoreError::ListUnavailable(BlockHash::from_lendian([7; 32]))
            ),
        ),
    ];
    for (payee, line) in cases {
        let r = rig(h);
        r.exec.chain().payee = payee;
        let (effects, lines) = r.tip(h);
        let wait = format!(
            "VoteGovernanceTriggers -- Not voting NO-FUNDING at height:{h}, waiting for a trigger for superblock:{sb}"
        );
        assert_eq!(lines, [line, wait]);
        assert!(r.ours().is_empty() && r.operator.signed().is_empty());
        assert_eq!(effects, [Effects::default()]);
        assert!(r.fatal().is_empty());
    }
}

/// An approved proposal outside its payment window at the superblock's time leaves no payments:
/// "empty payments" is logged. With none approved only "empty approvedProposals" is.
// Core: governance/signing.cpp:49-51, :108-110
#[test]
fn empty_payments_is_logged_only_when_proposals_were_approved() {
    let (_, h) = superblock();
    let no_payments = format!(
        "CreateSuperblockCandidate -- CreateSuperblockCandidate nHeight:{h} empty payments"
    );
    let none_approved = format!("CreateSuperblockCandidate -- nHeight:{h} empty approvedProposals");

    let r = rig(h);
    let late = clock().now + 30 * 24 * 60 * 60;
    r.env.set(GovClock::new(late, late), true, true);
    let approved = r.manager(|m| m.approved_proposals(&three_masternodes(), &r.p).len());
    assert_eq!(approved, 1);
    let (_, lines) = r.tip(h);
    assert_eq!(lines, [no_payments]);
    assert!(r.ours().is_empty() && r.operator.signed().is_empty());

    let r = rig_with(h, |store| store.objects.values_mut().for_each(|(_, s)| s.current.clear()));
    assert!(r.manager(|m| m.approved_proposals(&three_masternodes(), &r.p).is_empty()));
    let (_, lines) = r.tip(h);
    assert_eq!(lines, [none_approved]);
    assert!(r.ours().is_empty() && r.operator.signed().is_empty());
}

/// At the NO deadline without a trigger of ours, a competing trigger gets the NO vote.
// Core: governance/signing.cpp:232-297
#[test]
fn past_the_deadline_a_competitor_gets_no() {
    let (sb, h) = superblock();
    let at = sb - 3;
    let r = rig(at);
    r.exec.chain().payee = Ok(Some(pro_tx(2)));
    let other = r.admit(trigger(2, [9; 32], sb));
    let (effects, lines) = r.tip(at);
    assert_eq!(r.our_votes(&other).expect("voted")[&SIGNAL_FUNDING].outcome, OUTCOME_NO);
    assert_eq!(effects[0].relay_votes.len(), 1);
    assert!(has(
        &lines,
        &format!(
            "VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{} success",
            hash_hex(&other)
        )
    ));
    assert!(at > h);
}

/// A store fault other than an unavailable list stops V through `fatal` (Core's uncaught
/// exception); an invalid signature on the trigger or on a vote stops V through `assert_failed`
/// (Core's failed assertion), and in each case the command does no more.
// Core: governance/signing.cpp:139-151, :164, :303; active/masternode.cpp:300
#[test]
fn faults_and_invalid_signatures_stop_the_command() {
    let (sb, h) = superblock();
    let r = rig(h);
    r.exec.chain().payee = Err(StoreError::Read {
        what: "disk".into(),
    });
    let (effects, lines) = r.tip(h);
    assert_eq!(r.fatal().len(), 1);
    assert!(r.fatal()[0].contains("disk"));
    assert!(r.asserted().is_empty());
    assert!(lines.is_empty() && r.operator.signed().is_empty());
    assert_eq!(effects, [Effects::default()]);

    let r = rig(h);
    r.operator.set_invalid(true);
    let (_, lines) = r.tip(h);
    assert_eq!(r.asserted(), [SIGN_BASIC_ASSERT]);
    assert!(r.fatal().is_empty());
    assert!(r.ours().is_empty() && lines.is_empty());
    assert_eq!(r.operator.signed().len(), 1);

    let r = rig(h);
    let theirs = r.admit(identical(2, sb, &r));
    r.operator.set_invalid(true);
    r.tip(h);
    assert_eq!(r.asserted(), [SIGN_BASIC_ASSERT]);
    assert!(r.fatal().is_empty());
    assert!(r.our_votes(&theirs).is_none());
    assert_eq!(r.signer.voted_yes(), None);
}

/// A trigger the list does not accept (signed with a key that is not the masternode's) is
/// logged and not added; then there is nothing to vote YES on.
// Core: governance/signing.cpp:166-169
#[test]
fn an_invalid_trigger_is_not_added() {
    let (_, h) = superblock();
    let r = rig(h);
    let stranger = Arc::new(LabelOperator::new("not-the-operator"));
    stranger.set_identity(Some((pro_tx(1), testkit::numbered(1).collateral)));
    let signer = GovSigner::new(Arc::clone(&r.handle), stranger.clone());
    let (_, lines) = logged(|| signer.updated_block_tip(h));
    let lines: Vec<String> = lines.into_iter().map(|(_, l)| l).collect();
    assert_eq!(lines[0], "CGovernanceObject::CheckSignature -- VerifyInsecure() failed");
    assert!(lines[1].starts_with("CreateGovernanceTrigger -- Created trigger is invalid:"));
    assert!(r.ours().is_empty());
    assert_eq!(stranger.signed().len(), 1);
}

/// The forced rate check: with four close triggers of ours recorded it fails, so the trigger
/// is logged and neither added nor announced; with the record clear it passes.
// Core: governance/signing.cpp:171-175; governance/governance.cpp:862-867
#[test]
fn a_rate_check_failure_adds_nothing() {
    let (_, h) = superblock();
    let record = |store: &mut StoreState| {
        let mut buffer = RateCheckBuffer::new();
        for t in 0..4 {
            buffer.add(clock().adjusted - t);
        }
        let key = outpoint_key(&testkit::numbered(1).collateral);
        store.last_object.insert(
            key,
            LastObjectRecord {
                buffer,
                status_ok: true,
            },
        );
    };
    let r = rig_with(h, record);
    let (effects, lines) = r.tip(h);
    assert!(lines[0].starts_with(
        "CreateGovernanceTrigger -- Trigger rejected because of rate check failure hash("
    ));
    assert!(r.ours().is_empty());
    assert!(effects[0].relay_objects.is_empty() && effects[0].relay_votes.is_empty());
    let key = outpoint_key(&testkit::numbered(1).collateral);
    let after = r.manager(|m| m.last_object_record(&key).cloned()).expect("record");
    assert_eq!(after.buffer.count(), 4);
    assert!(after.status_ok);
}

/// Marks the stored object `hash` for deletion.
fn mark(r: &Rig, hash: [u8; 32]) {
    let list: MnList = three_masternodes();
    let mut m = r.handle.state_for_test();
    let at = m.at_tip(&list, clock().now, &r.p);
    at.objects.get_mut(&hash).expect("stored").mark_for_deletion(clock().now);
}

/// A failed YES vote ends the votes for the tip: the competitor past the deadline gets no NO.
/// A failed NO vote goes on to the next trigger.
// Core: governance/signing.cpp:223-228, :288-293
#[test]
fn yes_failure_returns_and_no_failure_continues() {
    let (sb, _) = superblock();
    let at = sb - 3;
    let r = rig(at);
    let theirs = r.admit(identical(2, sb, &r));
    let other = r.admit(trigger(3, [9; 32], sb));
    mark(&r, theirs);
    let (_, lines) = r.tip(at);
    assert!(has(
        &lines,
        &format!(
            "VoteGovernanceTriggers -- Voting YES-FUNDING for new trigger:{} failed",
            hash_hex(&theirs)
        )
    ));
    assert!(lines.iter().any(|l| l.starts_with(&format!(
        "VoteFundingTrigger -- Vote FUNDING {OUTCOME_YES} for trigger:{} failed:GOVERNANCE_EXCEPTION_NONE:",
        hash_hex(&theirs)
    ))));
    assert!(r.our_votes(&other).is_none());
    assert_eq!(r.signer.voted_yes(), None);

    let r = rig(at);
    r.exec.chain().payee = Ok(Some(pro_tx(2)));
    let first = r.admit(trigger(2, [8; 32], sb));
    let second = r.admit(trigger(3, [9; 32], sb));
    let (dead, live) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    mark(&r, dead);
    let (_, lines) = r.tip(at);
    assert!(has(
        &lines,
        &format!(
            "VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{} failed",
            hash_hex(&dead)
        )
    ));
    assert_eq!(r.our_votes(&live).expect("voted")[&SIGNAL_FUNDING].outcome, OUTCOME_NO);
}

/// The YES branch's record: an existing YES makes the trigger the voted-yes one, an existing NO
/// does not (so the plan runs again next tip), and neither votes.
// Core: governance/signing.cpp:198-216
#[test]
fn an_existing_funding_vote_is_not_repeated() {
    let (sb, h) = superblock();
    for (outcome, word) in [(OUTCOME_YES, "yes"), (OUTCOME_NO, "no")] {
        let r = rig(h);
        let theirs = r.admit(identical(2, sb, &r));
        {
            let list = three_masternodes();
            let mut m = r.handle.state_for_test();
            let p = r.p.clone();
            let at = m.at_tip(&list, clock().now, &p);
            let state = at.objects.get_mut(&theirs).expect("stored");
            state.current.insert(outpoint_key(&testkit::numbered(1).collateral), funding(outcome));
        }
        let (_, lines) = r.tip(h);
        assert_eq!(
            lines[0],
            format!(
                "VoteGovernanceTriggers -- Not voting YES-FUNDING for trigger:{}, we voted {word} for it already",
                hash_hex(&theirs)
            )
        );
        assert!(r.operator.signed().is_empty());
        let want = (outcome == OUTCOME_YES).then_some(theirs);
        assert_eq!(r.signer.voted_yes().map(|v| v.hash), want);
    }
}

/// Without a proTxHash, or unsynced, nothing is voted; unsynced, nothing is planned either.
// Core: governance/signing.cpp:42, :186-188
#[test]
fn gates_before_the_votes() {
    let (sb, h) = superblock();
    let r = rig(h);
    let theirs = r.admit(identical(2, sb, &r));
    r.operator.set_identity(None);
    let (_, lines) = r.tip(h);
    assert!(lines.is_empty());
    assert!(r.our_votes(&theirs).is_none() && r.operator.signed().is_empty());

    let r = rig(h);
    r.env.set(clock(), false, true);
    let (_, lines) = r.tip(h);
    assert!(lines.is_empty() && r.ours().is_empty() && r.operator.signed().is_empty());
}

/// Voted-yes is forgotten at its superblock's height before the plan, so the next window plans
/// again; and at the end of a tip whose best superblock exists, whatever its height.
// Core: governance/signing.cpp:327-329, :334-337
#[test]
fn voted_yes_resets() {
    let (sb, h) = superblock();
    let r = rig(h);
    r.tip(h);
    let ours = object::hash(&r.ours()[0]);
    assert_eq!(r.signer.voted_yes().map(|v| v.hash), Some(ours));
    r.tip(sb - 1);
    assert_eq!(r.signer.voted_yes().map(|v| v.hash), Some(ours));
    let (_, next) = nearest_superblock_heights(sb, &r.p);
    let h2 = next - r.p.superblock_maturity_window();
    r.handle.tip(h2 - 1).wait().expect("tip");
    r.tip(h2);
    let voted = r.signer.voted_yes().expect("a new plan voted");
    assert_eq!(voted.superblock_height, next);
    assert_ne!(voted.hash, ours);

    // Our YES trigger for `sb` is the best superblock at `sb`: a voted-yes for a later
    // superblock is reset at the end of that tip.
    let r = rig(h);
    r.tip(h);
    r.handle.tip(sb - 1).wait().expect("tip");
    let later = FundingTriggerVote {
        hash: [5; 32],
        data_hash: [6; 32],
        superblock_height: next,
    };
    r.signer.state.lock().expect("state").voted_yes = Some(later);
    r.tip(sb);
    assert_eq!(r.signer.voted_yes(), None);
}

/// A best superblock at another height leaves voted-yes alone.
#[test]
fn no_best_superblock_keeps_voted_yes() {
    let (_, h) = superblock();
    let r = rig(h);
    r.tip(h);
    r.tip(h + 1);
    assert!(r.signer.voted_yes().is_some());
    assert!(
        r.manager(|m| m.superblocks().best(&three_masternodes(), h + 1, m.objects(), &r.p))
            .is_none()
    );
}

/// A masternode's tip: the signer's steps, then governance's tip work at the same height, as one
/// command with two lock sessions, the signer's effects delivered first. A trigger for `sb` that
/// arrived after tip `sb - 1` gets its NO vote while the cached height is still `sb - 1`;
/// governance's tip at `sb` first leaves it outdated.
// Core: active/context.cpp:110-112; validationinterface.cpp:215-227; init.cpp:2196, :2223;
// governance/signing.cpp:325-338
#[test]
fn the_signer_votes_before_governance_moves_its_cached_height() {
    let (sb, _) = superblock();
    let r = rig(sb);
    let other = r.admit(trigger(2, [9; 32], sb));
    let commands = r.exec.log().len();
    take_events();
    let (done, lines) = logged(|| r.signer.updated_block_tip_with_governance(sb));
    let done = done.expect("ran").expect("governance is loaded");
    assert!(!done.index_fault);
    assert!(
        matches!(r.exec.log()[commands..], [ExecEvent::Enter(a), ExecEvent::Exit(b)] if a == b)
    );
    let locks: Vec<_> =
        take_events().into_iter().filter(|e| matches!(e, Event::Lock(_) | Event::Unlock)).collect();
    assert!(matches!(locks[..], [Event::Lock(_), Event::Unlock, Event::Lock(_), Event::Unlock]));
    let effects = r.sink.take();
    assert_eq!(effects.len(), 2, "the signer's, then the tip's");
    assert_eq!(effects[0].relay_votes.len(), 1);
    assert!(effects[1].relay_votes.is_empty());
    assert_eq!(r.our_votes(&other).expect("voted")[&SIGNAL_FUNDING].outcome, OUTCOME_NO);
    let hex = hash_hex(&other);
    let lines: Vec<String> = lines.into_iter().map(|(_, l)| l).collect();
    assert!(has(
        &lines,
        &format!("VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{hex} success")
    ));
    assert_eq!(r.manager(Manager::cached_height), sb);

    let r = rig(sb);
    let other = r.admit(trigger(2, [9; 32], sb));
    r.handle.tip(sb).wait().expect("ran");
    r.sink.take();
    let (_, lines) = r.tip(sb);
    assert!(r.our_votes(&other).is_none());
    let outdated =
        format!("VoteGovernanceTriggers -- Not voting NO-FUNDING for outdated trigger:{hex}");
    assert!(has(&lines, &outdated), "{lines:?}");
}

/// While governance is not loaded the command runs the signer's steps alone and answers no tip.
// Core: dsnotificationinterface.cpp:69-71
#[test]
fn the_tip_half_runs_only_while_governance_is_loaded() {
    let (sb, _) = superblock();
    let r = rig(sb);
    let other = r.admit(trigger(2, [9; 32], sb));
    r.handle.set_loaded(false);
    assert!(matches!(r.signer.updated_block_tip_with_governance(sb), Some(None)));
    assert_eq!(r.sink.take().len(), 1, "the signer's effects alone");
    assert_eq!(r.manager(Manager::cached_height), sb - 1);
    assert!(r.manager(|m| m.object(&other).is_some()));
    assert_eq!(r.operator.signed().len(), 1, "the NO vote on the trigger was signed");
}

/// A halted masternode makes no trigger as the first payee, supports no identical one and votes NO
/// on no competitor, while governance's own tip runs on. The halt lifted, it does all three.
#[test]
fn a_halted_masternode_makes_no_trigger_and_casts_no_vote() {
    let (sb, h) = superblock();
    let triggers: [fn(&Rig, i32) -> Option<GovObject>; 3] =
        [|_, _| None, |r, sb| Some(identical(2, sb, r)), |_, sb| Some(trigger(2, [9; 32], sb))];
    for (n, stored) in triggers.into_iter().enumerate() {
        for halted in [true, false] {
            let at = if n == 2 {
                sb - 3
            } else {
                h
            };
            let r = rig(at);
            r.operator.halted.store(halted, Ordering::SeqCst);
            let stored = stored(&r, sb).map(|obj| r.admit(obj));
            r.sink.take();
            let (done, _) = logged(|| r.signer.updated_block_tip_with_governance(at));
            assert!(done.expect("ran").is_some(), "governance's own tip");
            assert_eq!(r.manager(Manager::cached_height), at);
            let effects = r.sink.take();
            assert_eq!(effects[0] == Effects::default(), halted, "case {n}");
            assert_eq!(r.operator.signed().is_empty(), halted, "case {n}");
            assert_eq!(r.ours().is_empty(), halted || n == 1, "case {n}");
            if let Some(hash) = stored {
                assert_eq!(r.our_votes(&hash).is_none(), halted, "case {n}");
            }
        }
    }
}

/// The command is waited for, so a thread carrying the no-wait marker never posts it.
#[cfg(debug_assertions)]
#[test]
fn a_no_wait_thread_never_waits_for_the_signer_s_tip() {
    let (sb, _) = superblock();
    let r = rig(sb);
    let commands = r.exec.log().len();
    let _marked = dashd_chainstate::chain::NoWaitGuard::set();
    let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        r.signer.updated_block_tip_with_governance(sb)
    }));
    assert!(waited.is_err());
    assert_eq!(r.exec.log().len(), commands, "nothing posted");
}

/// Signs once with the label operator, then fails `SignBasic`'s assertion.
struct SignsOnce(Arc<LabelOperator>, std::sync::atomic::AtomicBool);

impl crate::operator::GovOperator for SignsOnce {
    fn identity(&self) -> (Option<[u8; 32]>, dash_primitives::OutPoint) {
        self.0.identity()
    }

    fn sign_basic(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        let signed = self.1.swap(true, std::sync::atomic::Ordering::SeqCst);
        if signed {
            None
        } else {
            self.0.sign_basic(hash)
        }
    }
}

/// Once the signer's steps take V's fatal or assert path, the command ends there: the effects
/// from before the stop reach the sink once, governance's tip work does not run and the cached
/// height stays. A store fault reading the payee (`fatal`), and a failed signature after the
/// trigger was added and announced (`assert_failed`), both end it.
// Core: active/context.cpp:110-112; governance/signing.cpp:139-151, :164, :303, :325-338;
// active/masternode.cpp:300
#[test]
fn the_signer_s_stop_skips_governance_s_tip() {
    let (_, h) = superblock();
    let r = rig(h);
    r.exec.chain().payee = Err(StoreError::Read {
        what: "disk".into(),
    });
    assert!(matches!(r.signer.updated_block_tip_with_governance(h), Some(None)));
    assert!(r.fatal()[0].contains("disk"));
    assert!(r.asserted().is_empty());
    assert_eq!(r.sink.take(), [Effects::default()]);
    assert_eq!(r.manager(Manager::cached_height), h - 1);

    let r = rig(h);
    let once = SignsOnce(Arc::clone(&r.operator), std::sync::atomic::AtomicBool::new(false));
    let signer = GovSigner::new(Arc::clone(&r.handle), Arc::new(once));
    take_events();
    assert!(matches!(signer.updated_block_tip_with_governance(h), Some(None)));
    let locks = take_events().into_iter().filter(|e| matches!(e, Event::Lock(_))).count();
    assert_eq!(locks, 1, "no tip work");
    assert_eq!(r.asserted(), [SIGN_BASIC_ASSERT]);
    assert!(r.fatal().is_empty());
    let ours = r.ours();
    assert_eq!(ours.len(), 1, "the trigger was added before the vote's signature failed");
    let effects = r.sink.take();
    assert_eq!(effects.len(), 1, "the signer's effects alone");
    assert_eq!(effects[0].relay_objects, [object::hash(&ours[0])]);
    assert!(effects[0].relay_votes.is_empty());
    assert_eq!(r.manager(Manager::cached_height), h - 1);
}

/// Core's scenario: after voting YES on our trigger, another active trigger with the same data
/// gets YES-FUNDING (and its YES log line), one with other data gets NO-FUNDING (and its NO log
/// line), and a later tip casts no new votes.
// Core: governance/signing.cpp:239-296, test/functional/feature_governance.py:336-371
#[test]
fn second_trigger_with_same_data_gets_yes_and_different_data_gets_no() {
    let (sb, h) = superblock();
    let r = rig(h);
    r.tip(h);
    let ours_obj = r.ours().pop().expect("our trigger");
    let ours = object::hash(&ours_obj);
    assert_eq!(
        r.signer.voted_yes(),
        Some(FundingTriggerVote {
            hash: ours,
            data_hash: object::data_hash(&ours_obj),
            superblock_height: sb,
        })
    );

    let same_obj = identical(2, sb, &r);
    assert_eq!(object::data_hash(&same_obj), object::data_hash(&ours_obj));
    let same = r.admit(same_obj);
    assert_ne!(same, ours);

    let other_obj = trigger(3, [9; 32], sb);
    assert_ne!(object::data_hash(&other_obj), object::data_hash(&ours_obj));
    let other = r.admit(other_obj);

    let (effects, lines) = r.tip(h + 1);
    assert_eq!(r.our_votes(&same).expect("voted same")[&SIGNAL_FUNDING].outcome, OUTCOME_YES);
    assert_eq!(r.our_votes(&other).expect("voted other")[&SIGNAL_FUNDING].outcome, OUTCOME_NO);
    assert_eq!(effects[0].relay_votes.len(), 2);
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Voting YES-FUNDING for trigger:{} success",
                hash_hex(&same)
            )
        ),
        "{lines:?}"
    );
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{} success",
                hash_hex(&other)
            )
        ),
        "{lines:?}"
    );
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Not voting NO-FUNDING for trigger:{}, we voted yes for it already",
                hash_hex(&ours)
            )
        ),
        "{lines:?}"
    );

    let no_on_ours = format!(
        "VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{} success",
        hash_hex(&ours)
    );
    assert!(!has(&lines, &no_on_ours), "{lines:?}");

    // Another block inside the maturity window casts no new votes.
    let (effects, lines) = r.tip(h + 2);
    assert!(effects[0].relay_votes.is_empty());
    assert!(!has(&lines, &no_on_ours), "{lines:?}");
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Not voting NO-FUNDING for trigger:{}, we voted yes for it already",
                hash_hex(&same)
            )
        ),
        "{lines:?}"
    );
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Not voting NO-FUNDING for trigger:{}, we voted no for it already",
                hash_hex(&other)
            )
        ),
        "{lines:?}"
    );

    // The superblock, then the five blocks Core's test watches: neither trigger that pays the
    // plan gets a NO, though the superblock has cleared the vote for it.
    for height in sb..=sb + 5 {
        r.handle.tip(height - 1).wait().expect("the tip ran");
        let (_, lines) = r.tip(height);
        assert_eq!(r.signer.voted_yes(), None);
        for hash in [&ours, &same] {
            let no = format!("Voting NO-FUNDING for trigger:{} success", hash_hex(hash));
            assert!(!lines.iter().any(|l| l.contains(&no)), "{height}: {lines:?}");
        }
    }
}

/// An existing YES vote on a stored trigger records its data hash, so a sibling trigger with the
/// same data gets YES-FUNDING in the pass.
// Core: governance/signing.cpp:204-207, :284-295
#[test]
fn existing_yes_vote_records_data_hash_for_same_data_trigger() {
    let (sb, h) = superblock();
    let r = rig(h);
    let t2 = identical(2, sb, &r);
    let t3 = identical(3, sb, &r);
    let data = object::data_hash(&t2);
    let h2 = r.admit(t2);
    let h3 = r.admit(t3);
    let (first, second) = if h2 < h3 {
        (h2, h3)
    } else {
        (h3, h2)
    };
    {
        let list = three_masternodes();
        let mut m = r.handle.state_for_test();
        let p = r.p.clone();
        let at = m.at_tip(&list, clock().now, &p);
        let state = at.objects.get_mut(&first).expect("stored");
        state.current.insert(outpoint_key(&testkit::numbered(1).collateral), funding(OUTCOME_YES));
    }
    let (effects, lines) = r.tip(h);
    assert_eq!(
        r.signer.voted_yes(),
        Some(FundingTriggerVote {
            hash: first,
            data_hash: data,
            superblock_height: sb,
        })
    );
    assert_eq!(r.our_votes(&second).expect("voted sibling")[&SIGNAL_FUNDING].outcome, OUTCOME_YES);
    assert_eq!(effects[0].relay_votes.len(), 1);
    assert!(
        has(
            &lines,
            &format!(
                "VoteGovernanceTriggers -- Voting YES-FUNDING for trigger:{} success",
                hash_hex(&second)
            )
        ),
        "{lines:?}"
    );
}
