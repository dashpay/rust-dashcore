//! The contribution phase (LQ4a-1 T1): `contribute`'s draws and output, `ReceiveMessage` for a
//! contribution, and `VerifyPendingContributions` with its 32-entry trigger (M2).

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::rc::Rc;

use dash_consensus::hash::sha256d;
use getrandom::SysRng;
use rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng, UnwrapErr};

use super::*;
use crate::dkg::bls::{
    BlsCtx, BlsIesMultiBlobs, BlsSchemeKind, BlsSigValue, IesSeed, make_new_key,
    verify_contribution_share, verify_insecure, verify_verification_vector,
};
use crate::dkg::reference::{DebugUpdate, TestMember, TestOperatorKey, quorum};
use crate::dkg::rng::{CoreRng, DkgRng, Draw, RangeDraw, ReplayRng, SeededRng};
use crate::dkg::session::fixture::{
    BLS, TestEnv, contributions, member_session, quorum_33, test_params,
};
use crate::dkg::session::{DkgBlsRunner, DkgEvent, OperatorKey, SerialRunner};
use crate::dkg::sim::SimErrorRates;
use dash_params::LlmqParams;

/// The draws a session makes, by tag, with each decision.
#[derive(Clone, Default)]
struct Tape(Rc<RefCell<Vec<String>>>);

impl Tape {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.borrow_mut())
    }
}

struct Recording {
    inner: CoreRng<SeededRng>,
    tape: Tape,
}

impl DkgRng for Recording {
    fn new_key(&mut self, why: KeyDraw) -> BlsSkValue {
        self.tape.0.borrow_mut().push(format!("Key({why:?})"));
        self.inner.new_key(why)
    }

    fn ies_seed(&mut self, recipients: usize) -> IesSeed {
        self.tape.0.borrow_mut().push(format!("Ies({recipients})"));
        self.inner.ies_seed(recipients)
    }

    fn rand_bool(&mut self, percent: u8, why: SimError) -> bool {
        let decision = self.inner.rand_bool(percent, why);
        self.tape.0.borrow_mut().push(format!("Bool({why:?})={decision}"));
        decision
    }

    fn rand_range(&mut self, n: u64, why: RangeDraw) -> u64 {
        self.tape.0.borrow_mut().push(format!("Range({why:?})"));
        self.inner.rand_range(n, why)
    }
}

fn recorded(env: &mut TestEnv, seed: u64) -> Tape {
    let tape = Tape::default();
    env.rng = Box::new(Recording {
        inner: CoreRng(SeededRng::new(seed)),
        tape: tape.clone(),
    });
    tape
}

/// An operator key whose decryption always fails.
struct NoDecrypt(TestOperatorKey);

impl OperatorKey for NoDecrypt {
    fn public_key(&self) -> BlsPkValue {
        self.0.public_key()
    }

    fn sign(&self, hash: &[u8; 32], legacy: bool) -> BlsSigValue {
        self.0.sign(hash, legacy)
    }

    fn decrypt_share(
        &self,
        _: &BlsIesMultiBlobs,
        _: usize,
        _: BlsSchemeKind,
    ) -> Option<BlsSkValue> {
        None
    }
}

/// An operator key that records the scheme flag it signs under.
struct FlagKey(TestOperatorKey, Rc<Cell<Option<bool>>>);

/// An operator key that records the scheme it reads a share under.
struct ShareKey(TestOperatorKey, Rc<Cell<Option<BlsSchemeKind>>>);

impl OperatorKey for ShareKey {
    fn public_key(&self) -> BlsPkValue {
        self.0.public_key()
    }

    fn sign(&self, hash: &[u8; 32], legacy: bool) -> BlsSigValue {
        self.0.sign(hash, legacy)
    }

    fn decrypt_share(
        &self,
        blobs: &BlsIesMultiBlobs,
        idx: usize,
        scheme: BlsSchemeKind,
    ) -> Option<BlsSkValue> {
        self.1.set(Some(scheme));
        self.0.decrypt_share(blobs, idx, scheme)
    }
}

impl OperatorKey for FlagKey {
    fn public_key(&self) -> BlsPkValue {
        self.0.public_key()
    }

    fn sign(&self, hash: &[u8; 32], legacy: bool) -> BlsSigValue {
        self.1.set(Some(legacy));
        self.0.sign(hash, legacy)
    }

    fn decrypt_share(
        &self,
        blobs: &BlsIesMultiBlobs,
        idx: usize,
        scheme: BlsSchemeKind,
    ) -> Option<BlsSkValue> {
        self.0.decrypt_share(blobs, idx, scheme)
    }
}

/// A runner that counts its calls, then returns `fixed` or the serial verdicts.
struct CountingRunner {
    calls: Rc<Cell<usize>>,
    fixed: Option<Vec<bool>>,
}

impl DkgBlsRunner for CountingRunner {
    fn verify_contribution_shares(
        &self,
        for_id: &[u8; 32],
        vvecs: &[&[BlsPkValue]],
        shares: &[&BlsSkValue],
        aggregated: bool,
        flag: BlsSchemeKind,
        rng: &mut dyn CryptoRng,
    ) -> ContributionVerdicts {
        self.calls.set(self.calls.get() + 1);
        match &self.fixed {
            Some(fixed) => ContributionVerdicts {
                verdicts: fixed.clone(),
                individually: false,
            },
            None => SerialRunner
                .verify_contribution_shares(for_id, vvecs, shares, aggregated, flag, rng),
        }
    }
}

/// A runner that records each call's `aggregated`, then returns the serial verdicts.
struct AggregatedRunner(Rc<RefCell<Vec<bool>>>);

impl DkgBlsRunner for AggregatedRunner {
    fn verify_contribution_shares(
        &self,
        for_id: &[u8; 32],
        vvecs: &[&[BlsPkValue]],
        shares: &[&BlsSkValue],
        aggregated: bool,
        flag: BlsSchemeKind,
        rng: &mut dyn CryptoRng,
    ) -> ContributionVerdicts {
        self.0.borrow_mut().push(aggregated);
        SerialRunner.verify_contribution_shares(for_id, vvecs, shares, aggregated, flag, rng)
    }
}

/// A session RNG that panics on any draw.
struct NoDraws;

impl DkgRng for NoDraws {
    fn new_key(&mut self, why: KeyDraw) -> BlsSkValue {
        panic!("a session draw: {why:?}")
    }

    fn ies_seed(&mut self, recipients: usize) -> IesSeed {
        panic!("a session draw: IES seed for {recipients}")
    }

    fn rand_bool(&mut self, _: u8, why: SimError) -> bool {
        panic!("a session draw: {why:?}")
    }

    fn rand_range(&mut self, _: u64, why: RangeDraw) -> u64 {
        panic!("a session draw: {why:?}")
    }
}

/// The OS RNG, counting the calls made to it.
struct CountingOs(Rc<Cell<usize>>);

impl CountingOs {
    fn os(&self) -> UnwrapErr<SysRng> {
        self.0.set(self.0.get() + 1);
        UnwrapErr(SysRng)
    }
}

impl TryRng for CountingOs {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.os().next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.os().next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.os().fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for CountingOs {}

fn texts(events: &[DkgEvent]) -> Vec<String> {
    events.iter().map(ToString::to_string).collect()
}

fn rows(env: &TestEnv, kind: &str) -> usize {
    env.store.writers(kind).len()
}

#[test]
fn contribute_draws_in_cores_order() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionOmit, 1).unwrap();
    env.sim.set(SimError::ContributionLie, 50).unwrap();
    let tape = recorded(&mut env, 3);
    assert!(session.contribute(&mut env.env()).unwrap().is_some());

    let tape = tape.take();
    assert_eq!(
        tape[..4],
        ["Key(Coefficient(0))", "Key(Coefficient(1))", "Bool(ContributionOmit)=false", "Ies(4)"]
    );
    let mut rest = tape[4..].iter();
    let mut lies = 0;
    for i in [0, 2, 3] {
        let decision = rest.next().expect("a lie decision per other member");
        if decision == "Bool(ContributionLie)=true" {
            lies += 1;
            assert_eq!(rest.next().unwrap(), &format!("Key(ContributionLie({i}))"));
        } else {
            assert_eq!(decision, "Bool(ContributionLie)=false");
        }
    }
    assert!(rest.next().is_none());
    assert_eq!(
        texts(&session.take_events())
            .iter()
            .filter(|t| t.starts_with("SendContributions -- lying for"))
            .count(),
        lies
    );
}

/// `CONTRIBUTION_INVALID` (v24.0.0 `a/dkgsession.cpp:112-118`), replayed: per other member in
/// index order it is drawn after `CONTRIBUTION_LIE` and the lie's fresh key, and where it fires
/// the blob holds the 32 zero bytes of the invalid secret key in place of the share, a lie's key
/// included, with Core's line. Our own share is never drawn for.
#[test]
fn an_invalid_share_is_drawn_after_the_lie_and_encrypts_the_zero_key() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionLie, 40).unwrap();
    env.sim.set(SimError::ContributionInvalid, 60).unwrap();
    let mut seeded = SeededRng::new(9);
    let mut key = || make_new_key(&mut seeded);
    let coefficients = [key(), key()];
    let lie = [key(), key()];
    let seed = IesSeed {
        ephemeral_sk: key(),
        iv_seed: [7; 32],
    };
    let mut draws: Vec<Draw> = coefficients
        .iter()
        .enumerate()
        .map(|(j, sk)| Draw::Key(KeyDraw::Coefficient(j as u32), sk.clone()))
        .collect();
    draws.push(Draw::Ies(4, seed));
    draws.extend([
        // Member 0: a lie, then the invalid share.
        Draw::Bool(SimError::ContributionLie, 40, true),
        Draw::Key(KeyDraw::ContributionLie(0), lie[0].clone()),
        Draw::Bool(SimError::ContributionInvalid, 60, true),
        // Member 2: a lie only.
        Draw::Bool(SimError::ContributionLie, 40, true),
        Draw::Key(KeyDraw::ContributionLie(2), lie[1].clone()),
        Draw::Bool(SimError::ContributionInvalid, 60, false),
        // Member 3: the invalid share only.
        Draw::Bool(SimError::ContributionLie, 40, false),
        Draw::Bool(SimError::ContributionInvalid, 60, true),
    ]);
    let mut replay = ReplayRng::new(draws);
    let qc = session
        .contribute(&mut DkgEnv {
            rng: &mut replay,
            ..env.env()
        })
        .unwrap()
        .expect("sent");
    replay.finish().expect("Core's draws, in Core's order");

    let flag = BLS.scheme();
    let sent: Vec<BlsSkValue> = keys
        .iter()
        .enumerate()
        .map(|(j, key)| key.decrypt_share(qc.blobs(), j, flag).expect("decrypts"))
        .collect();
    for j in [0, 3] {
        assert_eq!(sent[j].to_bytes(flag), [0; 32], "member {j}: the zero plaintext");
        assert!(!sent[j].is_valid(), "member {j}");
    }
    assert_eq!(sent[1], session.own_shares[1], "our own share");
    assert_eq!(sent[2], lie[1], "member 2: the lie's key");
    let invalid: Vec<String> =
        texts(&session.take_events()).into_iter().filter(|t| t.contains("invalid")).collect();
    let line = |j: usize| {
        format!("SendContributions -- sending invalid (zero) share to {}", members[j].pro_tx_hash)
    };
    assert_eq!(invalid, [line(0), line(3)]);
}

#[test]
fn an_omitted_contribution_draws_nothing_after_the_decision() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionOmit, 100).unwrap();
    let tape = recorded(&mut env, 3);
    assert!(session.contribute(&mut env.env()).unwrap().is_none());

    assert_eq!(tape.take().last().unwrap(), "Bool(ContributionOmit)=true");
    assert!(
        !env.debug.updates.contains(&DebugUpdate::Session(SessionStatusBit::SentContributions))
    );
    assert_eq!(
        texts(&session.take_events()),
        [
            "Contribute -- generating contributions",
            "Contribute -- generated contributions",
            "SendContributions -- sending contributions",
            "SendContributions -- omitting",
        ]
    );
    assert_eq!(session.own_shares.len(), 4, "the polynomial stays in the session");
}

#[test]
fn a_lie_replaces_only_other_members_shares_and_the_true_shares_stay() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionLie, 100).unwrap();
    let qc = session.contribute(&mut env.env()).unwrap().unwrap();

    for (j, key) in keys.iter().enumerate() {
        let id = &session.member_ids[j];
        assert!(verify_contribution_share(
            id,
            &session.own_vvec,
            &session.own_shares[j],
            BLS.scheme()
        ));
        let sent = key.decrypt_share(qc.blobs(), j, BLS.scheme()).expect("decrypts");
        let fits = verify_contribution_share(id, qc.vvec(), &sent, BLS.scheme());
        assert_eq!(fits, j == 1, "member {j}");
        assert_eq!(sent == session.own_shares[j], j == 1, "member {j}");
    }
}

#[test]
fn an_honest_contribution_is_signed_consistent_and_reads_back() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(2), true);
    let mut env = TestEnv::new(&keys[2], 2);
    let qc = session.contribute(&mut env.env()).unwrap().unwrap();

    assert!(verify_verification_vector(qc.vvec(), BLS.scheme()));
    for (j, key) in keys.iter().enumerate() {
        let share = key.decrypt_share(qc.blobs(), j, BLS.scheme()).expect("decrypts");
        assert!(verify_contribution_share(&session.member_ids[j], qc.vvec(), &share, BLS.scheme()));
    }
    assert!(verify_insecure(qc.sig(), &members[2].operator_pk, qc.sign_hash(), BLS.scheme()));
    let read = Contribution::read(&qc.payload(BLS.scheme()), &params, BLS).expect("reads");
    assert_eq!(read.session_hash(), qc.session_hash());
    assert_eq!(read.sign_hash(), qc.sign_hash());
    assert_eq!(env.debug.updates, [DebugUpdate::Session(SessionStatusBit::SentContributions)]);
}

#[test]
fn an_invalid_recipient_key_stops_the_contribution_at_that_member() {
    let params = test_params(4);
    let (mut members, keys) = quorum(4, 1);
    members[2].operator_pk = BlsPkValue::invalid();
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionLie, 100).unwrap();
    let tape = recorded(&mut env, 3);
    assert!(session.contribute(&mut env.env()).unwrap().is_none());

    assert_eq!(tape.take().last().unwrap(), "Key(ContributionLie(2))");
    let who = members[2].pro_tx_hash;
    assert_eq!(
        texts(&session.take_events()).last().unwrap(),
        &format!("SendContributions -- failed to encrypt contribution for {who}")
    );
    assert!(env.debug.updates.is_empty());
}

#[test]
fn the_signature_is_legacy_iff_v19_is_not_active_after_the_base() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    for v19 in [true, false] {
        let mut session = member_session(&params, &members, Some(0), v19);
        let mut env = TestEnv::new(&keys[0], 2);
        let flag = Rc::new(Cell::new(None));
        env.key = Box::new(FlagKey(keys[0].clone(), flag.clone()));
        session.contribute(&mut env.env()).unwrap().unwrap();
        assert_eq!(flag.get(), Some(!v19));
    }
}

#[test]
fn a_received_share_is_read_under_the_chains_scheme() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = contributions(&params, &members, &keys, [2]).remove(0);
    for bls in [BlsCtx::BASIC, BlsCtx::LEGACY] {
        let mut session = member_session(&params, &members, Some(1), true);
        let mut env = TestEnv::new(&keys[1], 2);
        let scheme = Rc::new(Cell::new(None));
        env.key = Box::new(ShareKey(keys[1].clone(), scheme.clone()));
        let mut env = DkgEnv {
            bls,
            ..env.env()
        };
        session.receive_contribution(qc.clone(), &mut env).expect("relayed");
        assert_eq!(scheme.get(), Some(bls.scheme()));
    }
}

#[test]
fn contribute_runs_once() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut env = TestEnv::new(&keys[0], 2);
    let mut member = member_session(&params, &members, Some(0), true);
    assert!(member.contribute(&mut env.env()).unwrap().is_some());
    assert_eq!(member.contribute(&mut env.env()).unwrap_err(), DkgFault::PhaseOrder);
    let mut observer = member_session(&params, &members, None, true);
    assert!(observer.contribute(&mut env.env()).unwrap().is_none());
    assert_eq!(observer.contribute(&mut env.env()).unwrap_err(), DkgFault::PhaseOrder);
}

#[test]
fn an_observer_keeps_the_vvec_writes_nothing_and_relays() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = contributions(&params, &members, &keys, [3]).remove(0);
    let mut session = member_session(&params, &members, None, true);
    let mut env = TestEnv::new(&keys[0], 2);
    let inv = session.receive_contribution(qc.clone(), &mut env.env()).expect("relayed");

    assert_eq!(
        inv,
        DkgInv {
            kind: DkgMsgKind::Contribution,
            hash: *qc.session_hash()
        }
    );
    assert_eq!(session.member_state[3].received_vvec.as_deref(), Some(qc.vvec()));
    assert!(env.store.rows.is_empty());
    assert!(session.pending.is_empty());
    assert_eq!(
        session.contribution(qc.session_hash()).map(Contribution::session_hash),
        Some(qc.session_hash())
    );
    let who = members[3].pro_tx_hash;
    assert_eq!(
        texts(&session.take_events()),
        [
            format!("ReceiveMessage -- received contribution from {who}"),
            "ReceiveMessage -- received and relayed contribution. received=1/4".into(),
        ]
    );
    assert_eq!(env.debug.updates, [DebugUpdate::Member(3, MemberStatusBit::ReceivedContribution)]);
}

#[test]
fn a_member_writes_the_vvec_and_queues_each_decrypted_share_its_own_included() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    let own = session.contribute(&mut env.env()).unwrap().unwrap();
    let other = contributions(&params, &members, &keys, [3]).remove(0);
    session.receive_contribution(own, &mut env.env()).unwrap();
    session.receive_contribution(other, &mut env.env()).unwrap();

    assert_eq!(env.store.writers("V"), [members[1].pro_tx_hash, members[3].pro_tx_hash]);
    assert_eq!(session.pending, [1, 3]);
    assert!(session.member_state[3].received_sk.is_some());
    assert!(session.member_state[3].encrypted.is_some());
    assert!(
        texts(&session.take_events())
            .contains(&"ReceiveMessage -- decrypted our contribution share".into())
    );
}

#[test]
fn a_share_that_does_not_decrypt_is_complained_about_without_a_lie_draw() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = contributions(&params, &members, &keys, [3]).remove(0);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.key = Box::new(NoDecrypt(keys[1].clone()));
    env.sim.set(SimError::ComplainLie, 100).unwrap();
    let tape = recorded(&mut env, 3);
    assert!(session.receive_contribution(qc, &mut env.env()).is_some());

    assert!(tape.take().is_empty());
    assert!(session.member_state[3].we_complain);
    assert!(session.pending.is_empty());
    assert_eq!(
        env.debug.updates.last(),
        Some(&DebugUpdate::Member(3, MemberStatusBit::WeComplain))
    );
    let who = members[3].pro_tx_hash;
    assert_eq!(
        texts(&session.take_events()).last().unwrap(),
        &format!("ReceiveMessage -- contribution from {who} could not be decrypted")
    );
}

/// Member `from`'s signed contribution in which the blob for each member of `zero_for` encrypts
/// the 32 zero bytes of an invalid secret key, and every other blob its true share.
fn zero_share_contribution(
    params: &LlmqParams,
    members: &[TestMember],
    keys: &[TestOperatorKey],
    from: usize,
    zero_for: &[usize],
) -> Contribution {
    let mut sender = member_session(params, members, Some(from), true);
    let mut env = TestEnv::new(&keys[from], 0x2e);
    sender.contribute(&mut env.env()).unwrap().unwrap();
    let invalid = BlsSkValue::invalid();
    assert_eq!(invalid.to_bytes(BLS.scheme()), [0; 32]);
    let pks: Vec<BlsPkValue> = members.iter().map(|m| m.operator_pk.clone()).collect();
    let recipients: Vec<(&BlsPkValue, &BlsSkValue)> = pks
        .iter()
        .zip(&sender.own_shares)
        .enumerate()
        .map(|(i, (pk, sk))| {
            (
                pk,
                if zero_for.contains(&i) {
                    &invalid
                } else {
                    sk
                },
            )
        })
        .collect();
    let seed = env.rng.ies_seed(members.len());
    let (blobs, encrypted) = encrypt_shares(&seed, &recipients);
    assert!(encrypted);
    let qc = Contribution::unsigned(
        sender.llmq_type,
        &sender.base.hash,
        &members[from].pro_tx_hash,
        &sender.own_vvec,
        &blobs,
        BLS.scheme(),
    );
    let sig = keys[from].sign(qc.sign_hash(), false);
    qc.with_sig(sig, BLS.scheme())
}

#[test]
fn a_share_that_decrypts_to_an_invalid_key_is_complained_about_and_relayed() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = zero_share_contribution(&params, &members, &keys, 3, &[1]);
    let decrypted = keys[1].decrypt_share(qc.blobs(), 1, BLS.scheme()).expect("decrypts");
    assert!(!decrypted.is_valid(), "the blob decrypts to the invalid key");

    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ComplainLie, 100).unwrap();
    let tape = recorded(&mut env, 3);
    let inv = session.receive_contribution(qc.clone(), &mut env.env()).expect("relayed");

    assert_eq!(
        inv,
        DkgInv {
            kind: DkgMsgKind::Contribution,
            hash: *qc.session_hash()
        }
    );
    assert!(tape.take().is_empty(), "no COMPLAIN_LIE draw on this branch");
    let state = &session.member_state[3];
    assert!(state.we_complain);
    assert!(state.received_sk.is_none());
    assert!(state.encrypted.is_none());
    assert_eq!(state.received_vvec.as_deref(), Some(qc.vvec()));
    assert!(session.pending.is_empty());
    assert_eq!(env.store.writers("V"), [members[3].pro_tx_hash]);
    assert_eq!((rows(&env, "E"), rows(&env, "S")), (0, 0));
    assert_eq!(
        env.debug.updates,
        [
            DebugUpdate::Member(3, MemberStatusBit::ReceivedContribution),
            DebugUpdate::Member(3, MemberStatusBit::WeComplain),
        ]
    );
    let who = members[3].pro_tx_hash;
    assert_eq!(
        texts(&session.take_events()),
        [
            format!("ReceiveMessage -- received contribution from {who}"),
            "ReceiveMessage -- received and relayed contribution. received=1/4".into(),
            format!("ReceiveMessage -- contribution from {who} decrypted to an invalid share"),
        ]
    );

    session.verify_pending_contributions(&mut env.env());
    assert_eq!((rows(&env, "E"), rows(&env, "S")), (0, 0), "no later verification sees it");
}

#[test]
fn an_invalid_share_in_our_own_contribution_is_complained_about_too() {
    // Unlike COMPLAIN_LIE, the branch has no `member->idx != myIdx` condition (rc.5 :241).
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let own = zero_share_contribution(&params, &members, &keys, 1, &[1]);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    session.receive_contribution(own, &mut env.env()).expect("relayed");

    assert!(session.member_state[1].we_complain);
    assert!(session.pending.is_empty());
    let who = members[1].pro_tx_hash;
    assert_eq!(
        texts(&session.take_events()).last().unwrap(),
        &format!("ReceiveMessage -- contribution from {who} decrypted to an invalid share")
    );
}

#[test]
fn an_invalid_share_for_another_member_leaves_ours_on_the_honest_path() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = zero_share_contribution(&params, &members, &keys, 3, &[2]);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    session.receive_contribution(qc, &mut env.env()).expect("relayed");

    assert!(!session.member_state[3].we_complain);
    assert_eq!(session.pending, [3]);
    session.verify_pending_contributions(&mut env.env());
    assert_eq!(env.store.writers("S"), [members[3].pro_tx_hash]);
    assert!(!session.member_state[3].we_complain);
}

#[test]
fn an_invalid_share_does_not_count_toward_the_pending_trigger() {
    let (members, keys, all) = quorum_33();
    let params = test_params(33);
    let zero = zero_share_contribution(&params, members, keys, 1, &[0]);
    let mut session = member_session(&params, members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    session.receive_contribution(zero, &mut env.env()).unwrap();
    for qc in &all[2..] {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }
    assert!(session.member_state[1].we_complain);
    assert_eq!(session.pending.len(), 31);
    assert_eq!((rows(&env, "E"), rows(&env, "S")), (0, 0));
}

#[test]
fn complain_lie_draws_only_for_another_members_decrypted_share() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    let own = session.contribute(&mut env.env()).unwrap().unwrap();
    let other = contributions(&params, &members, &keys, [2]).remove(0);
    env.sim.set(SimError::ComplainLie, 100).unwrap();
    let tape = recorded(&mut env, 3);

    session.receive_contribution(own, &mut env.env()).unwrap();
    assert!(tape.take().is_empty());
    session.receive_contribution(other, &mut env.env()).unwrap();
    assert_eq!(tape.take(), ["Bool(ComplainLie)=true"]);
    assert_eq!(session.pending, [1]);
    assert!(session.member_state[2].we_complain);
    let who = members[2].pro_tx_hash;
    assert!(
        texts(&session.take_events())
            .contains(&format!("ReceiveMessage -- lying/complaining for {who}"))
    );
}

#[test]
fn a_second_distinct_contribution_marks_the_member_bad_and_a_third_is_dropped() {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let first = contributions(&params, &members, &keys, [2]).remove(0);
    let alt = |seed| {
        let mut s = member_session(&params, &members, Some(2), true);
        s.contribute(&mut TestEnv::new(&keys[2], seed).env()).unwrap().unwrap()
    };
    let (second, third) = (alt(0x51), alt(0x52));
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);

    assert!(session.receive_contribution(first, &mut env.env()).is_some());
    let inv = session.receive_contribution(second.clone(), &mut env.env()).expect("relayed");
    assert_eq!(inv.hash, *second.session_hash());
    assert!(session.receive_contribution(third, &mut env.env()).is_none());

    assert!(session.member_state[2].bad);
    assert_eq!(session.pending, [2], "only the first is processed");
    assert_eq!(env.store.writers("V").len(), 1);
    let bad = DebugUpdate::Member(2, MemberStatusBit::Bad);
    assert_eq!(env.debug.updates.iter().filter(|u| **u == bad).count(), 1);
    let who = members[2].pro_tx_hash;
    let events = texts(&session.take_events());
    assert!(events.contains(&format!("ReceiveMessage -- {who} did send multiple contributions")));
    assert_eq!(
        events.last().unwrap(),
        &format!("ReceiveMessage -- received contribution from {who}")
    );
}

#[test]
fn the_32nd_push_verifies_inside_its_receive_and_logs_first() {
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    for qc in &all[..31] {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }
    assert_eq!((rows(&env, "E"), rows(&env, "S"), session.pending.len()), (0, 0, 31));
    session.take_events();

    session.receive_contribution(all[31].clone(), &mut env.env()).unwrap();
    assert_eq!((rows(&env, "E"), rows(&env, "S"), session.pending.len()), (32, 32, 0));
    let events = texts(&session.take_events());
    assert_eq!(events[0], "VerifyPendingContributions -- verified 32 pending contributions");
    assert_eq!(
        events[1],
        format!("ReceiveMessage -- received contribution from {}", members[31].pro_tx_hash)
    );
    assert_eq!(events.last().unwrap(), "ReceiveMessage -- decrypted our contribution share");

    session.receive_contribution(all[32].clone(), &mut env.env()).unwrap();
    session.verify_pending_contributions(&mut env.env());
    assert_eq!((rows(&env, "E"), rows(&env, "S"), session.pending.len()), (33, 33, 0));
    assert_eq!(
        texts(&session.take_events()).last().unwrap(),
        "VerifyPendingContributions -- verified 1 pending contributions"
    );
}

#[test]
fn shares_that_are_not_pushed_delay_the_trigger() {
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    env.key = Box::new(NoDecrypt(keys[0].clone()));
    session.receive_contribution(all[1].clone(), &mut env.env()).unwrap();
    env.key = Box::new(keys[0].clone());
    env.sim.set(SimError::ComplainLie, 100).unwrap();
    session.receive_contribution(all[2].clone(), &mut env.env()).unwrap();
    env.sim.set(SimError::ComplainLie, 0).unwrap();
    for qc in all.iter().skip(3).chain([&all[0]]) {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }
    assert_eq!(session.pending.len(), 31);
    assert_eq!(rows(&env, "S"), 0);
}

#[test]
fn a_member_made_bad_after_its_push_gets_no_row() {
    let (members, keys, all) = quorum_33();
    let params = test_params(33);
    let mut again = member_session(&params, members, Some(5), true);
    let second = again.contribute(&mut TestEnv::new(&keys[5], 0x55).env()).unwrap().unwrap();
    let mut session = member_session(&params, members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    session.receive_contribution(all[5].clone(), &mut env.env()).unwrap();
    session.receive_contribution(second, &mut env.env()).unwrap();
    for qc in all.iter().enumerate().filter(|(i, _)| *i != 5).map(|(_, qc)| qc).take(31) {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }

    assert!(session.pending.is_empty());
    assert_eq!(rows(&env, "E"), 31);
    assert_eq!(rows(&env, "S"), 31);
    assert!(!env.store.writers("E").contains(&members[5].pro_tx_hash));
    assert!(
        texts(&session.take_events())
            .contains(&"VerifyPendingContributions -- verified 32 pending contributions".into())
    );
}

#[test]
fn nothing_left_after_filtering_clears_without_a_verify() {
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    let calls = Rc::new(Cell::new(0));
    env.runner = Box::new(CountingRunner {
        calls: calls.clone(),
        fixed: None,
    });
    session.receive_contribution(all[3].clone(), &mut env.env()).unwrap();
    session.mark_bad(3, &mut env.debug);
    session.take_events();
    session.verify_pending_contributions(&mut env.env());

    assert_eq!(calls.get(), 0);
    assert!(session.pending.is_empty());
    assert_eq!(rows(&env, "E"), 0);
    assert_eq!(
        texts(&session.take_events()),
        ["VerifyPendingContributions -- all 1 pending contributions were from bad or \
             complained-about members, nothing to verify"]
    );
}

#[test]
fn a_verdict_count_mismatch_returns_without_clearing() {
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    env.runner = Box::new(CountingRunner {
        calls: Rc::default(),
        fixed: Some(Vec::new()),
    });
    session.receive_contribution(all[3].clone(), &mut env.env()).unwrap();
    session.take_events();
    session.verify_pending_contributions(&mut env.env());

    assert_eq!(session.pending, [3]);
    assert_eq!((rows(&env, "E"), rows(&env, "S")), (1, 0));
    assert_eq!(
        texts(&session.take_events()),
        ["VerifyPendingContributions -- VerifyContributionShares returned result of size 0 but \
             size 1 was expected, something is wrong"]
    );
}

#[test]
fn one_invalid_share_among_32_is_the_only_complaint() {
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    for qc in &all[..31] {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }
    // Pending entry 12 sits in the second batch of 8: replace its share with member 13's
    // share of another polynomial.
    let tampered = session.pending[12];
    session.member_state[tampered].received_sk = session.member_state[13].received_sk.clone();
    session.receive_contribution(all[31].clone(), &mut env.env()).unwrap();

    let complained: Vec<usize> = (0..33).filter(|&i| session.member_state[i].we_complain).collect();
    assert_eq!(complained, [tampered]);
    assert_eq!(rows(&env, "S"), 31);
    assert!(!env.store.writers("S").contains(&members[tampered].pro_tx_hash));
    let who = members[tampered].pro_tx_hash;
    assert!(texts(&session.take_events()).contains(&format!(
        "VerifyPendingContributions -- invalid contribution from {who}. will complain later"
    )));
}

/// A member session as member 1 of four that has received member 2's contribution twice, as an
/// equal session hash re-delivered (m6 (d)); the second time under `sim`.
fn received_twice(sim: SimErrorRates) -> (DkgSession<TestMember>, TestEnv, ProTxHash) {
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let qc = contributions(&params, &members, &keys, [2]).remove(0);
    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    session.receive_contribution(qc.clone(), &mut env.env()).expect("relayed");
    env.sim = sim;
    session.receive_contribution(qc, &mut env.env()).expect("relayed again");
    assert_eq!(session.member_state[2].contributions.len(), 1);
    (session, env, members[2].pro_tx_hash)
}

#[test]
fn an_equal_session_hash_re_delivered_to_a_member_is_written_and_queued_again() {
    // Core processes it again (`l/dkgsession.cpp:234`, :260): a second `qdkg_V` row and a second
    // push, and the pending verify writes a `qdkg_E` row for each entry (`a/dkgsession.cpp:136-143`).
    let (mut session, mut env, who) = received_twice(SimErrorRates::default());
    assert_eq!(session.pending, [2, 2]);
    assert_eq!(env.store.writers("V"), [who, who]);
    session.verify_pending_contributions(&mut env.env());
    assert_eq!(env.store.writers("E"), [who, who]);
    assert!(session.pending.is_empty());
}

#[test]
fn a_complaint_on_the_re_delivery_skips_the_share_already_queued() {
    // The second processing lies about the member while its first push waits, so the pending
    // verify filters it out (`a/dkgsession.cpp:138`).
    let mut sim = SimErrorRates::default();
    sim.set(SimError::ComplainLie, 100).unwrap();
    let (mut session, mut env, _) = received_twice(sim);
    assert!(session.member_state[2].we_complain);
    assert_eq!(session.pending, [2]);
    session.take_events();
    session.verify_pending_contributions(&mut env.env());
    assert!(env.store.writers("E").is_empty());
    assert!(env.store.writers("S").is_empty());
    assert_eq!(
        texts(&session.take_events()),
        ["VerifyPendingContributions -- all 1 pending contributions were from bad or \
             complained-about members, nothing to verify"]
    );
}

#[test]
fn a_pending_batch_is_aggregated_unless_a_checked_vvec_was_read_legacy() {
    // `aggregated = !anyLegacyVvec`, the OR of `receivedVvecsLegacyScheme` over the members
    // checked (`a/dkgsession.cpp:160-169,188-189`; `l/dkgsession.cpp:225`, v24.0.0).
    let params = test_params(4);
    let (members, keys) = quorum(4, 1);
    let others = contributions(&params, &members, &keys, [2, 3]);
    let read = |qc: &Contribution, bls: BlsCtx| {
        Contribution::read(&qc.payload(bls.scheme()), &params, bls).expect("reads")
    };
    // (member 2's read, member 3's read, member 3 made bad before the verify): the legacy read
    // last, first, and on a member the verify filters out.
    let cases = [
        (BLS, BLS, false),
        (BLS, BlsCtx::LEGACY, false),
        (BlsCtx::LEGACY, BLS, false),
        (BLS, BlsCtx::LEGACY, true),
    ];
    let mut seen = Vec::new();
    for (bls2, bls3, bad) in cases {
        let mut session = member_session(&params, &members, Some(1), true);
        let mut env = TestEnv::new(&keys[1], 2);
        let calls = Rc::new(RefCell::new(Vec::new()));
        env.runner = Box::new(AggregatedRunner(calls.clone()));
        session.receive_contribution(read(&others[0], bls2), &mut env.env()).unwrap();
        session.receive_contribution(read(&others[1], bls3), &mut env.env()).unwrap();
        assert_eq!(session.member_state[2].received_vvec_legacy, bls2.scheme().is_legacy());
        assert_eq!(session.member_state[3].received_vvec_legacy, bls3.scheme().is_legacy());
        assert_eq!(session.pending, [2, 3]);
        if bad {
            session.mark_bad(3, &mut env.debug);
        }
        session.verify_pending_contributions(&mut env.env());
        assert!((0..4).all(|i| !session.member_state[i].we_complain));
        assert_eq!(
            rows(&env, "S"),
            if bad {
                1
            } else {
                2
            }
        );
        seen.push(calls.take());
    }
    assert_eq!(seen, [[true], [false], [false], [true]]);
}

#[test]
fn a_shared_coefficient_checks_each_share_alone_and_logs_cores_line_first() {
    // `VerifyVerificationVectors` refuses the batch, so each contribution is checked alone
    // (`bls/bls_worker.cpp:706-736`, v24.0.0). The worker's `LogPrint` (:718) is written at
    // once, before the records `VerifyPendingContributions` and `ReceiveMessage` batch. Its count
    // is `vvecs.size()`, the members left after the bad and complained-about ones are skipped.
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    for qc in &all[..31] {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }
    let (honest, copier) = (session.pending[3], session.pending[12]);
    let coefficient = session.member_state[honest].received_vvec.as_ref().unwrap()[1].clone();
    session.member_state[copier].received_vvec.as_mut().unwrap()[1] = coefficient;
    let dropped = session.pending[20];
    session.mark_bad(dropped, &mut env.debug);
    session.take_events();
    session.receive_contribution(all[31].clone(), &mut env.env()).unwrap();

    let complained: Vec<usize> = (0..33).filter(|&i| session.member_state[i].we_complain).collect();
    assert_eq!(complained, [copier]);
    assert_eq!((rows(&env, "E"), rows(&env, "S")), (31, 30));
    assert!(!env.store.writers("E").contains(&members[dropped].pro_tx_hash));
    let events = session.take_events();
    assert_eq!(
        events[0],
        DkgEvent {
            record: None,
            func: "CBLSWorker::AsyncVerifyContributionShares",
            text: "batch verification-vector check failed; verifying 31 contributions individually"
                .into(),
        }
    );
    assert_eq!(
        events[0].to_string(),
        "CBLSWorker::AsyncVerifyContributionShares -- batch verification-vector check failed; \
         verifying 31 contributions individually"
    );
    let who = members[copier].pro_tx_hash;
    assert_eq!(
        texts(&events[1..4]),
        [
            format!(
                "VerifyPendingContributions -- invalid contribution from {who}. will complain later"
            ),
            "VerifyPendingContributions -- verified 32 pending contributions".into(),
            format!("ReceiveMessage -- received contribution from {}", members[31].pro_tx_hash),
        ]
    );
    assert!(events[1].record.is_some());
    assert_eq!(events[2].record, events[1].record);
    assert!(events[3].record.is_some());
    assert_ne!(events[3].record, events[1].record);
    assert_eq!(events.iter().filter(|e| e.record.is_none()).count(), 1);
}

#[test]
fn the_batch_weights_come_from_the_injected_rng_never_the_sessions() {
    // The weights `VerifyContributionShares` draws (`bls/bls_worker.cpp:500-540`, v24.0.0) are
    // no session draw: a session RNG that panics on any draw lets the pending verify finish.
    let (members, keys, all) = quorum_33();
    let mut session = member_session(&test_params(33), members, Some(0), true);
    let mut env = TestEnv::new(&keys[0], 2);
    env.rng = Box::new(NoDraws);
    let draws = Rc::new(Cell::new(0));
    env.weights = Box::new(CountingOs(draws.clone()));
    for qc in &all[..32] {
        session.receive_contribution(qc.clone(), &mut env.env()).unwrap();
    }

    assert!(session.pending.is_empty());
    assert_eq!(rows(&env, "S"), 32);
    assert!((0..33).all(|i| !session.member_state[i].we_complain));
    // One weight per contribution in each batch of 8.
    assert!(draws.get() >= 32, "{} draws", draws.get());
}

/// The simplepose clone section's quorum shape: 5 members, threshold 3
/// (`feature_llmq_simplepose.py:44-45`).
fn clone_params() -> LlmqParams {
    LlmqParams {
        threshold: 3,
        ..test_params(5)
    }
}

/// A base hash whose internal and display byte orders differ.
fn clone_base() -> QuorumHash {
    QuorumHash::from(std::array::from_fn::<u8, 32, _>(|k| k as u8 + 1))
}

/// Coefficient `i` of a clone (`a/dkgsession.cpp:59-62`), computed apart from the session:
/// SHA256d over the base hash's 32 internal-order bytes and `i` as 4 LE bytes, byte 0 cleared.
fn expected_clone_coefficient(base: &QuorumHash, i: u32) -> BlsSkValue {
    let mut preimage = base.as_bytes().to_vec();
    preimage.extend_from_slice(&i.to_le_bytes());
    let mut bytes = sha256d(&preimage);
    bytes[0] = 0;
    BlsSkValue::from_canonical(&bytes, BlsSchemeKind::Basic).expect("below the group order")
}

#[test]
fn a_cloned_coefficient_is_the_hash_of_the_base_and_its_le_index() {
    let base = clone_base();
    for i in 0..4 {
        assert_eq!(cloned_coefficient(&base, i), expected_clone_coefficient(&base, i), "i = {i}");
    }
}

/// `CONTRIBUTION_CLONE` is `Contribute`'s first draw (v24.0.0 `a/dkgsession.cpp:53`): when it
/// fires no coefficient is drawn, otherwise the `threshold` coefficient draws follow it, and at
/// rate 0 it draws nothing (`random.cpp:653-657`).
#[test]
fn the_clone_is_drawn_first_and_the_coefficients_only_when_it_does_not_fire() {
    let params = clone_params();
    let (members, keys) = quorum(5, 1);
    let honest = ["Key(Coefficient(0))", "Key(Coefficient(1))", "Key(Coefficient(2))", "Ies(5)"];
    for (rate, expected) in [(100, &["Bool(ContributionClone)=true", "Ies(5)"][..]), (0, &honest)] {
        let mut session = member_session(&params, &members, Some(1), true);
        let mut env = TestEnv::new(&keys[1], 2);
        env.sim.set(SimError::ContributionClone, rate).unwrap();
        let tape = recorded(&mut env, 3);
        assert!(session.contribute(&mut env.env()).unwrap().is_some());
        assert_eq!(tape.take(), expected, "rate {rate}");
        let cloned = texts(&session.take_events()).iter().any(|t| t.contains("cloned"));
        assert_eq!(cloned, rate == 100, "rate {rate}");
    }

    let mut session = member_session(&params, &members, Some(1), true);
    let mut env = TestEnv::new(&keys[1], 2);
    env.sim.set(SimError::ContributionClone, 50).unwrap();
    let mut seeded = SeededRng::new(9);
    let mut draws = vec![Draw::Bool(SimError::ContributionClone, 50, false)];
    draws.extend((0..3).map(|j| Draw::Key(KeyDraw::Coefficient(j), make_new_key(&mut seeded))));
    draws.push(Draw::Ies(
        5,
        IesSeed {
            ephemeral_sk: make_new_key(&mut seeded),
            iv_seed: [7; 32],
        },
    ));
    let mut replay = ReplayRng::new(draws);
    let sent = session
        .contribute(&mut DkgEnv {
            rng: &mut replay,
            ..env.env()
        })
        .unwrap();
    assert!(sent.is_some());
    replay.finish().expect("the clone decision, then the coefficients");
}

#[test]
fn a_non_member_draws_nothing_with_the_clone_on() {
    let params = clone_params();
    let (members, keys) = quorum(5, 1);
    let mut session = member_session(&params, &members, None, true);
    let mut env = TestEnv::new(&keys[0], 2);
    env.sim.set(SimError::ContributionClone, 100).unwrap();
    env.rng = Box::new(NoDraws);
    assert!(session.contribute(&mut env.env()).unwrap().is_none());
}

/// Two members dealing a clone send byte-equal verification vectors, those of the coefficients
/// derived from the base, keep the shares of that polynomial, and log Core's line between
/// "generating" and "generated contributions" (`a/dkgsession.cpp:52-74`).
#[test]
fn members_dealing_a_clone_send_byte_equal_vvecs_of_the_derived_coefficients() {
    let params = clone_params();
    let (members, keys) = quorum(5, 1);
    let base = clone_base();
    let coefficients: Vec<BlsSkValue> =
        (0..3).map(|i| expected_clone_coefficient(&base, i)).collect();
    let flag = BLS.scheme();
    let bytes = |vvec: &[BlsPkValue]| vvec.iter().map(|pk| pk.to_bytes(flag)).collect::<Vec<_>>();
    let mut sent = Vec::new();
    for me in [0, 3] {
        let mut session = member_session(&params, &members, Some(me), true);
        session.base.hash = base;
        let mut env = TestEnv::new(&keys[me], 2 + me as u64);
        env.sim.set(SimError::ContributionClone, 100).unwrap();
        let qc = session.contribute(&mut env.env()).unwrap().expect("sent");

        let (vvec, shares) =
            generate_contributions(&coefficients, &session.member_ids).expect("valid shares");
        let vvec_bytes = bytes(qc.vvec());
        assert_eq!(vvec_bytes, bytes(&vvec), "member {me}");
        assert_eq!(session.own_shares, shares, "member {me}");
        assert_eq!(
            texts(&session.take_events())[..4],
            [
                "Contribute -- generating contributions",
                "Contribute -- dealing a cloned contribution",
                "Contribute -- generated contributions",
                "SendContributions -- sending contributions",
            ]
        );
        sent.push(vvec_bytes);
    }
    assert_eq!(sent[0], sent[1]);
}
