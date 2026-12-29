//! SB8's verifier-only cases (EV addendum m3): Core's `CFinalCommitment::Verify` over an injected
//! member source, every rejection in Core's order, and the SB0 §5.1 mutation gate: `membersSig`
//! binds the multiset of signing keys and nothing else.

use std::cell::Cell;
use std::sync::Arc;

use dash_consensus::BlockId;
use dash_consensus::ctx::{Deployment, DeploymentView};
use dash_consensus::primitives::P2pCommitment;
use dash_params::LlmqType;
use dash_params::{BuriedDeployment, ChainParamsBuilder, ChainSetup, Network, Release};
use dash_pkc::bls::core::{BlsPkValue, BlsSigValue};
use dash_pkc::bls::{
    BlsEagerPk, BlsEagerSig, BlsPublicKey, BlsScIetf, BlsSchemeKind, BlsSecretKey, BlsSigId,
    BlsSignature,
};
use dash_primitives::{DynBitset, OutPoint, QuorumHash, QuorumVvecHash, TxHash};

use super::*;
use crate::effect::Effect;
use crate::llmq::{CompleteChain, LlmqCtx, MemberError};
use crate::testkit::{MemChain, pro_tx};
use crate::types::ProTxHash;

const TEST: LlmqType = LlmqType::LlmqTest;
/// The base: a cycle boundary of LLMQ_TEST (`dkgInterval` 24).
const BASE: u32 = 48;

/// A masternode with an operator key: a basic-scheme key from ikm `[seed; 32]`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    pro_tx_hash: ProTxHash,
    collateral: OutPoint,
    seed: u8,
}

fn secret(seed: u8) -> BlsSecretKey<BlsScIetf> {
    BlsSecretKey::from_ikm(&[seed; 32]).expect("a key")
}

fn pk_value(pk: &BlsPublicKey<BlsScIetf>) -> BlsPkValue {
    BlsPkValue::from_canonical(&pk.to_bytes(), BlsSchemeKind::Basic).expect("canonical")
}

fn sig_value(sig: &BlsSignature<BlsScIetf>) -> BlsSigValue {
    BlsSigValue::from_canonical(&sig.to_bytes(), BlsSchemeKind::Basic).expect("canonical")
}

impl MnEntryView for Member {
    fn pro_tx_hash(&self) -> &ProTxHash {
        &self.pro_tx_hash
    }
    fn collateral(&self) -> &OutPoint {
        &self.collateral
    }
    fn is_evo(&self) -> bool {
        false
    }
    fn is_banned(&self) -> bool {
        false
    }
    fn confirmed_hash_is_null(&self) -> bool {
        false
    }
    fn confirmed_hash_with_protx(&self) -> &[u8; 32] {
        &[1; 32]
    }
}

impl OperatorKeyView for Member {
    fn operator_key(&self) -> BlsPkValue {
        pk_value(&secret(self.seed).public_key())
    }
}

fn member(seed: u8) -> Arc<Member> {
    Arc::new(Member {
        pro_tx_hash: pro_tx(seed),
        collateral: OutPoint::new(TxHash::from([seed; 32]), 0),
        seed,
    })
}

/// The injected member source: a fixed roster, and how often it was read.
struct Roster {
    members: Vec<Arc<Member>>,
    reads: Cell<usize>,
}

impl Roster {
    fn of(seeds: &[u8]) -> Roster {
        Roster {
            members: seeds.iter().map(|&s| member(s)).collect(),
            reads: Cell::new(0),
        }
    }
}

impl QuorumMemberSource for Roster {
    type Entry = Arc<Member>;
    type Error = ();
    fn members(
        &self,
        _: LlmqType,
        _: BlockId,
        _: &mut dyn EffectSink,
    ) -> Result<QuorumMembers<Arc<Member>>, MemberError<()>> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.members.clone().into())
    }
}

/// A member source that gives `lists` in turn, one per read (`None`: a failed read), and panics
/// on a read past them.
struct Reads {
    lists: Vec<Option<Vec<Arc<Member>>>>,
    reads: Cell<usize>,
}

impl Reads {
    fn of(lists: &[Option<&[u8]>]) -> Reads {
        Reads {
            lists: lists
                .iter()
                .map(|l| l.map(|seeds| seeds.iter().map(|&s| member(s)).collect()))
                .collect(),
            reads: Cell::new(0),
        }
    }
}

impl QuorumMemberSource for Reads {
    type Entry = Arc<Member>;
    type Error = ();
    fn members(
        &self,
        _: LlmqType,
        base: BlockId,
        _: &mut dyn EffectSink,
    ) -> Result<QuorumMembers<Arc<Member>>, MemberError<()>> {
        let n = self.reads.get();
        self.reads.set(n + 1);
        match &self.lists[n] {
            Some(list) => Ok(list.clone().into()),
            None => Err(MemberError::Missing(base)),
        }
    }
}

/// V19 active everywhere (basic scheme, non-rotated version 3); nothing else.
struct V19Only;

impl DeploymentView for V19Only {
    fn active_after(&self, _: Option<BlockId>, d: Deployment) -> bool {
        d == Deployment::Buried(BuriedDeployment::V19)
    }
    fn active_at(&self, _: BlockId, d: Deployment) -> bool {
        d == Deployment::Buried(BuriedDeployment::V19)
    }
}

fn regtest() -> ChainSetup {
    ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest")
}

/// A linear chain `0 ..= 60`: `BlockId(h)` at height `h`.
fn chain() -> MemChain {
    let mut chain = MemChain::new();
    let genesis = chain.genesis();
    chain.extend(genesis, 60);
    chain
}

fn bits(size: usize, set: &[usize]) -> DynBitset {
    let mut data = vec![0u8; size.div_ceil(8)];
    for &i in set {
        data[i / 8] |= 1 << (i % 8);
    }
    DynBitset::new(size as u64, data).expect("a bitset of `size` bits")
}

/// The commitment of LLMQ_TEST (size 3, minSize 2) at `BASE` with every member valid, signed by
/// the operator keys `signer_seeds` (at the positions `signers`) and the quorum key of seed 99.
fn commitment(
    chain: &MemChain,
    params: &ChainSetup,
    signers: &[usize],
    signer_seeds: &[u8],
) -> P2pCommitment {
    let size = usize::from(params.consensus.llmq(TEST).expect("configured").size);
    let quorum_key = secret(99);
    let mut qc = P2pCommitment::with_objects(
        3,
        TEST,
        QuorumHash::from(*chain.hash(BlockId(BASE)).as_bytes()),
        None,
        bits(size, signers),
        bits(size, &(0..size).collect::<Vec<_>>()),
        BlsEagerPk::new(pk_value(&quorum_key.public_key()), BlsSchemeKind::Basic),
        QuorumVvecHash::from([0x11; 32]),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
    );
    sign(&mut qc, signer_seeds, 99);
    qc
}

/// The hash `qc`'s signatures are over, in the basic scheme.
fn commitment_hash(qc: &P2pCommitment) -> [u8; 32] {
    build_commitment_hash(
        qc.llmq_type(),
        &qc.quorum_hash(),
        qc.valid_members(),
        qc.bls().quorum_public_key,
        qc.quorum_vvec_hash().as_bytes(),
        BlsCtx::BASIC,
    )
}

/// Signs `qc` as it stands: `membersSig` the secure aggregate of `signer_seeds`' signatures,
/// `quorumSig` the key of `quorum_seed`.
fn sign(qc: &mut P2pCommitment, signer_seeds: &[u8], quorum_seed: u8) {
    sign_over(qc, commitment_hash(qc), signer_seeds, quorum_seed);
}

/// [`sign`] over `hash`.
fn sign_over(qc: &mut P2pCommitment, hash: [u8; 32], signer_seeds: &[u8], quorum_seed: u8) {
    let keys: Vec<_> = signer_seeds.iter().map(|&s| secret(s)).collect();
    let sigs: Vec<_> = keys.iter().map(|k| k.sign_with(&hash, BlsSigId::Basic)).collect();
    let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
    let members_sig = BlsSignature::secure_aggregate(
        &sigs.iter().collect::<Vec<_>>(),
        &pks.iter().collect::<Vec<_>>(),
    )
    .expect("an aggregate");
    *qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        BlsEagerSig::new(sig_value(&members_sig), BlsSchemeKind::Basic),
    );
    let quorum_sig = secret(quorum_seed).sign_with(&hash, BlsSigId::Basic);
    *qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        BlsEagerSig::new(sig_value(&quorum_sig), BlsSchemeKind::Basic),
        qc.bls().members_sig.clone(),
    );
}

struct Fixture {
    params: ChainSetup,
    chain: MemChain,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture {
            params: regtest(),
            chain: chain(),
        }
    }

    /// Runs `f` on a context over this fixture's chain and parameters, and a fresh effect sink.
    fn with_ctx<R>(&self, f: impl FnOnce(&LlmqCtx<'_, ()>, &mut Vec<Effect>) -> R) -> R {
        self.with_ctx_under(&V19Only, f)
    }

    /// [`Fixture::with_ctx`] under `deployments`.
    fn with_ctx_under<R>(
        &self,
        deployments: &dyn DeploymentView,
        f: impl FnOnce(&LlmqCtx<'_, ()>, &mut Vec<Effect>) -> R,
    ) -> R {
        self.with_ctx_in(deployments, BlsCtx::BASIC, f)
    }

    /// [`Fixture::with_ctx_under`] in the scheme of `bls`.
    fn with_ctx_in<R>(
        &self,
        deployments: &dyn DeploymentView,
        bls: BlsCtx,
        f: impl FnOnce(&LlmqCtx<'_, ()>, &mut Vec<Effect>) -> R,
    ) -> R {
        let view = CompleteChain::<()>::new(&self.chain);
        let ctx = LlmqCtx::new(&self.params, &view, deployments, bls).expect("in domain");
        f(&ctx, &mut Vec::new())
    }

    fn verify(
        &self,
        roster: &Roster,
        qc: &P2pCommitment,
        check_sigs: bool,
    ) -> Result<(), CommitmentError<()>> {
        self.verify_on(roster, qc, check_sigs.then_some(SigPath::Sync))
    }

    fn verify_on<M: QuorumMemberSource<Entry = Arc<Member>, Error = ()>>(
        &self,
        roster: &M,
        qc: &P2pCommitment,
        sigs: Option<SigPath>,
    ) -> Result<(), CommitmentError<()>> {
        self.with_ctx(|ctx, effects| {
            verify_commitment(ctx, roster, qc, BlockId(BASE), sigs, effects)
        })
    }

    fn verify_quorum(
        &self,
        roster: &Roster,
        qc: &P2pCommitment,
    ) -> Result<VerifiedQuorum, CommitmentError<()>> {
        self.with_ctx(|ctx, effects| {
            verify_quorum(ctx, roster, qc, BlockId(BASE), SigPath::Sync, effects)
        })
    }
}

const REJECTED_MEMBERS: Result<(), CommitmentError<()>> =
    Err(CommitmentError::Rejected(CommitmentReject::MembersSignature));

#[test]
fn a_signed_commitment_verifies_with_its_roster() {
    let f = Fixture::new();
    // Roster [1, 2, 3], members 1 and 2 signing (bits [1, 1, 0]).
    let roster = Roster::of(&[1, 2, 3]);
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    assert_eq!(f.verify(&roster, &qc, true), Ok(()));
    assert_eq!(roster.reads.get(), 2, "Verify and VerifySignatureAsync each read the members");
    let verified = f.verify_quorum(&roster, &qc).expect("verified");
    assert_eq!(verified.quorum_hash(), &qc.quorum_hash());
    assert_eq!(verified.llmq_type(), TEST);
    assert_eq!(verified.quorum_index(), 0);
    assert_eq!(verified.public_key(), qc.bls().quorum_public_key.value());
}

/// SB0 §5.1's mutation gate (DEC-105 f1): the verdict depends on the multiset of the operator
/// keys at the signer positions and on nothing else.
#[test]
fn members_sig_binds_the_signing_key_multiset_only() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    // The roster Core computes: [A, B, C] with bits [1, 1, 0].
    assert_eq!(f.verify(&Roster::of(&[1, 2, 3]), &qc, true), Ok(()));
    // A permutation of the signers: [B, A, C], the same inputs and verdict.
    assert_eq!(f.verify(&Roster::of(&[2, 1, 3]), &qc, true), Ok(()));
    // A non-signer changed: [A, B, D] (Sol's case), the same verdict.
    assert_eq!(f.verify(&Roster::of(&[1, 2, 4]), &qc, true), Ok(()));
    // The signing-key multiset changed: a signer replaced by an outsider, or swapped with the
    // non-signer.
    assert_eq!(f.verify(&Roster::of(&[1, 4, 3]), &qc, true), REJECTED_MEMBERS);
    assert_eq!(f.verify(&Roster::of(&[1, 3, 2]), &qc, true), REJECTED_MEMBERS);
    // A key repeated: the multiset {A, A} is not {A, B}.
    assert_eq!(f.verify(&Roster::of(&[1, 1, 3]), &qc, true), REJECTED_MEMBERS);
    // Without signature checks the roster is never read for keys.
    assert_eq!(f.verify(&Roster::of(&[1, 4, 3]), &qc, false), Ok(()));
}

/// No member list leaves verification (SB0 §5.1, DEC-105 f1): the verified quorum carries its
/// identity and key, and nothing that names a member.
#[test]
fn a_verified_quorum_exposes_no_members() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let verified = f.verify_quorum(&Roster::of(&[1, 2, 3]), &qc).expect("verified");
    let shown = format!("{verified:?}");
    for seed in [1u8, 2, 3] {
        let member = format!("{:?}", pro_tx(seed));
        assert!(!shown.contains(&member), "{shown} names {member}");
    }
    // Its whole public surface: type, hash, index, key.
    let _: (LlmqType, &QuorumHash, i16, &BlsPkValue) = (
        verified.llmq_type(),
        verified.quorum_hash(),
        verified.quorum_index(),
        verified.public_key(),
    );
}

#[test]
fn the_quorum_signature_is_checked_after_the_members_signature() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let mut qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    // The quorum key's signature by another key.
    sign(&mut qc, &[1, 2], 98);
    assert_eq!(
        f.verify(&roster, &qc, true),
        Err(CommitmentError::Rejected(CommitmentReject::QuorumSignature))
    );
    // Both wrong: the members signature is reported, as Core checks it first.
    sign(&mut qc, &[1, 3], 98);
    assert_eq!(f.verify(&roster, &qc, true), REJECTED_MEMBERS);
}

/// Every structural rejection, each with a commitment that passes every earlier check.
#[test]
fn every_structural_rejection_in_cores_order() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let good = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let rejects = |qc: &P2pCommitment| match f.verify(&roster, qc, true) {
        Err(CommitmentError::Rejected(r)) => Some(r),
        Ok(()) => None,
        other => panic!("{other:?}"),
    };
    let with = |edit: &dyn Fn(&mut P2pCommitment)| {
        let mut qc = good.clone();
        edit(&mut qc);
        rejects(&qc)
    };
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            0,
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::Version {
            found: 0,
            expected: 3
        })
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            1,
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::Version {
            found: 1,
            expected: 3
        })
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            QuorumHash::from([7; 32]),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::QuorumHash)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            Some(1),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::QuorumIndex)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            bits(4, &[0, 1]),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::SignersSize)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            bits(2, &[0, 1]),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::ValidMembersSize)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            bits(3, &[0]),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::ValidMembersCount)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            bits(3, &[2]),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::SignersCount)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            BlsEagerPk::new(BlsPkValue::invalid(), BlsSchemeKind::Basic),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::QuorumPublicKey)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            QuorumVvecHash::from([0; 32]),
            qc.bls().quorum_sig.clone(),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::VvecHash)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            qc.bls().quorum_sig.clone(),
            BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic)
        )),
        Some(CommitmentReject::MembersSigObject)
    );
    assert_eq!(
        with(&|qc| *qc = P2pCommitment::with_objects(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            qc.bls().quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
            qc.bls().members_sig.clone()
        )),
        Some(CommitmentReject::QuorumSigObject)
    );
    // Earlier checks win: a wrong version and a wrong hash report the version.
    assert!(matches!(
        with(&|qc| {
            qc.set_version(1);
            *qc = P2pCommitment::with_objects(
                qc.version(),
                qc.llmq_type(),
                QuorumHash::from([7; 32]),
                qc.quorum_index(),
                qc.signers().clone(),
                qc.valid_members().clone(),
                qc.bls().quorum_public_key.clone(),
                qc.quorum_vvec_hash(),
                qc.bls().quorum_sig.clone(),
                qc.bls().members_sig.clone(),
            );
        }),
        Some(CommitmentReject::Version { .. })
    ));
}

/// Bits at or past the number of members: Core rejects them before any signature check.
#[test]
fn bits_past_the_members_are_rejected() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    // Two members: the valid bit at 2 is past them.
    assert_eq!(
        f.verify(&Roster::of(&[1, 2]), &qc, false),
        Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(2)))
    );
    // Valid bits for the two only, a signer at 2.
    let mut qc = commitment(&f.chain, &f.params, &[0, 2], &[1, 3]);
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        bits(3, &[0, 1]),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        f.verify(&Roster::of(&[1, 2]), &qc, false),
        Err(CommitmentError::Rejected(CommitmentReject::SignerBit(2)))
    );
    // No members (the type not enabled at the base, say): the first set bit is reported.
    assert_eq!(
        f.verify(&Roster::of(&[]), &qc, false),
        Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(0)))
    );
}

/// BL-475: the members are read where Core's `Verify(…, checkSigs)` reads them: not at all when a
/// structural check fails first (`llmq/commitment.cpp` v24:177), once when the bit checks stop it,
/// and with `checkSigs` once more in `VerifySignatureAsync` (:53), whatever the signatures then
/// give. The mined path reads once.
#[test]
fn members_are_read_where_core_reads_them() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let run = |qc: &P2pCommitment, seeds: &[u8], sigs: Option<SigPath>| {
        let roster = Roster::of(seeds);
        let verdict = f.verify_on(&roster, qc, sigs);
        (verdict, roster.reads.get())
    };
    let sync = Some(SigPath::Sync);
    assert_eq!(run(&qc, &[1, 2, 3], sync), (Ok(()), 2));
    assert_eq!(run(&qc, &[3, 2, 1], sync), (REJECTED_MEMBERS, 2));
    assert_eq!(run(&qc, &[1, 2, 3], None), (Ok(()), 1));
    assert_eq!(run(&qc, &[1, 2, 3], Some(SigPath::Mined)), (Ok(()), 1));
    assert_eq!(
        run(&qc, &[1, 2], sync),
        (Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(2))), 1)
    );
    let unsigned = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        run(&unsigned, &[1, 2, 3], sync),
        (Err(CommitmentError::Rejected(CommitmentReject::QuorumSigObject)), 0)
    );
}

/// BL-851 (LQ2 D27): the member count of `Verify`'s dump (v24:178-186) is given whenever the
/// first member read was made, a bit check's reject included, and never before it.
#[test]
fn the_member_count_follows_the_first_read() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let run = |qc: &P2pCommitment,
               members: &dyn QuorumMemberSource<Entry = Arc<Member>, Error = ()>,
               sigs| {
        f.with_ctx(|ctx, effects| {
            verify_commitment_counted(ctx, members, qc, BlockId(BASE), sigs, effects)
        })
    };
    assert_eq!(run(&qc, &Roster::of(&[1, 2, 3]), None), (Some(3), Ok(())));
    assert_eq!(run(&qc, &Roster::of(&[1, 2, 3]), Some(SigPath::Sync)), (Some(3), Ok(())));
    // A bit check after the read: the count of the read, not the bit or the size.
    assert_eq!(
        run(&qc, &Roster::of(&[1, 2]), None),
        (Some(2), Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(2))))
    );
    assert_eq!(
        run(&qc, &Roster::of(&[]), None),
        (Some(0), Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(0))))
    );
    // One member, the first offending bit 2: the count is not the bit.
    let gap = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        bits(3, &[0, 2]),
        bits(3, &[0, 2]),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        run(&gap, &Roster::of(&[1]), None),
        (Some(1), Err(CommitmentError::Rejected(CommitmentReject::ValidMemberBit(2))))
    );
    // A signature check after the read.
    assert_eq!(run(&qc, &Roster::of(&[3, 2, 1]), Some(SigPath::Sync)), (Some(3), REJECTED_MEMBERS));
    // A structural reject before the read, and a failed read: no count.
    let unsigned = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        run(&unsigned, &Roster::of(&[1, 2, 3]), None),
        (None, Err(CommitmentError::Rejected(CommitmentReject::QuorumSigObject)))
    );
    let unknown = P2pCommitment::with_objects(
        qc.version(),
        LlmqType::Llmq400_60,
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        run(&unknown, &Roster::of(&[1, 2, 3]), None),
        (None, Err(CommitmentError::Rejected(CommitmentReject::LlmqType)))
    );
    assert_eq!(
        run(&qc, &Reads::of(&[None]), None),
        (None, Err(CommitmentError::Members(MemberError::Missing(BlockId(BASE)))))
    );
    // A failed second read keeps the first's count.
    assert_eq!(
        run(&qc, &Reads::of(&[Some(&[1, 2, 3]), None]), Some(SigPath::Sync)),
        (Some(3), Err(CommitmentError::Members(MemberError::Missing(BlockId(BASE)))))
    );
}

/// BL-475: `VerifySignatureAsync` checks the signatures against its own read (:53), not the one
/// `Verify` checked the bits against (:177); a failure of that second read is no verdict.
#[test]
fn the_signatures_follow_the_second_read() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[4, 5]);
    let sync = Some(SigPath::Sync);
    let run = |reads: &Reads| f.verify_on(reads, &qc, sync);
    assert_eq!(run(&Reads::of(&[Some(&[1, 2, 3]), Some(&[4, 5, 6])])), Ok(()));
    assert_eq!(run(&Reads::of(&[Some(&[4, 5, 6]), Some(&[1, 2, 3])])), REJECTED_MEMBERS);
    let failed = Reads::of(&[Some(&[4, 5, 6]), None]);
    assert_eq!(run(&failed), Err(CommitmentError::Members(MemberError::Missing(BlockId(BASE)))));
    assert_eq!(failed.reads.get(), 2);
    // The mined path checks the first read.
    let mined = Reads::of(&[Some(&[4, 5, 6])]);
    assert_eq!(f.verify_on(&mined, &qc, Some(SigPath::Mined)), Ok(()));
}

/// A type the chain does not configure is Core's first rejection ("invalid llmqType"); a base
/// with no parent its second. A chain or member read failure is no verdict.
#[test]
fn unknown_types_and_parentless_bases_reject_and_read_failures_do_not() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let mut unknown = qc.clone();
    unknown = P2pCommitment::with_objects(
        unknown.version(),
        LlmqType::Llmq400_60,
        unknown.quorum_hash(),
        unknown.quorum_index(),
        unknown.signers().clone(),
        unknown.valid_members().clone(),
        unknown.bls().quorum_public_key.clone(),
        unknown.quorum_vvec_hash(),
        unknown.bls().quorum_sig.clone(),
        unknown.bls().members_sig.clone(),
    );
    assert_eq!(
        f.verify(&Roster::of(&[1, 2, 3]), &unknown, true),
        Err(CommitmentError::Rejected(CommitmentReject::LlmqType))
    );
    // Genesis as the base: parentless.
    let parentless = f.with_ctx(|ctx, effects| {
        verify_commitment(ctx, &Roster::of(&[1, 2, 3]), &qc, BlockId(0), None, effects)
    });
    assert_eq!(parentless, Err(CommitmentError::Rejected(CommitmentReject::ParentlessBase)));

    /// A source whose view fails.
    struct Failing;
    impl QuorumMemberSource for Failing {
        type Entry = Arc<Member>;
        type Error = ();
        fn members(
            &self,
            _: LlmqType,
            base: BlockId,
            _: &mut dyn EffectSink,
        ) -> Result<QuorumMembers<Arc<Member>>, MemberError<()>> {
            Err(MemberError::Missing(base))
        }
    }
    let failed = f.with_ctx(|ctx, effects| {
        verify_commitment(ctx, &Failing, &qc, BlockId(BASE), Some(SigPath::Sync), effects)
    });
    assert_eq!(failed, Err(CommitmentError::Members(MemberError::Missing(BlockId(BASE)))));
}

/// A single-member LLMQ_TEST and its commitment by member 5, with the member's plain signature
/// and a quorum signature by another key.
fn single_member() -> (Fixture, P2pCommitment) {
    let mut f = Fixture::new();
    let p = f.params.consensus.llmq_mut(TEST).expect("configured");
    p.size = 1;
    p.min_size = 1;
    p.threshold = 1;
    let mut qc = commitment(&f.chain, &f.params, &[0], &[5]);
    // A null vvec hash is allowed for a single member.
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        QuorumVvecHash::from([0; 32]),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    let hash = commitment_hash(&qc);
    // The member's plain signature, not a secure aggregate.
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        BlsEagerSig::new(
            sig_value(&secret(5).sign_with(&hash, BlsSigId::Basic)),
            BlsSchemeKind::Basic,
        ),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        BlsEagerSig::new(
            sig_value(&secret(99).sign_with(&hash, BlsSigId::Basic)),
            BlsSchemeKind::Basic,
        ),
        qc.bls().members_sig.clone(),
    );
    (f, qc)
}

/// A single-member type: `membersSig` is the one member's own signature, and no members is a
/// rejection of its own.
#[test]
fn a_single_member_quorum() {
    let (mut f, mut qc) = single_member();
    assert_eq!(f.verify(&Roster::of(&[5]), &qc, true), Ok(()));
    // No members at the second read (BL-475): `VerifySignatureAsync`'s own check (:54).
    assert_eq!(
        f.verify_on(&Reads::of(&[Some(&[5]), Some(&[])]), &qc, Some(SigPath::Sync)),
        Err(CommitmentError::Rejected(CommitmentReject::NoMembers))
    );
    assert_eq!(
        f.verify(&Roster::of(&[6]), &qc, true),
        Err(CommitmentError::Rejected(CommitmentReject::MemberSignature))
    );
    // Mined: Core's verdict on that path (SB8 D18; possible security note: see manager).
    assert_eq!(f.verify_on(&Roster::of(&[5]), &qc, Some(SigPath::Mined)), Ok(()));
    assert_eq!(f.verify_on(&Roster::of(&[6]), &qc, Some(SigPath::Mined)), Ok(()));
    let mut both_wrong = qc.clone();
    both_wrong = P2pCommitment::with_objects(
        both_wrong.version(),
        both_wrong.llmq_type(),
        both_wrong.quorum_hash(),
        both_wrong.quorum_index(),
        both_wrong.signers().clone(),
        both_wrong.valid_members().clone(),
        both_wrong.bls().quorum_public_key.clone(),
        both_wrong.quorum_vvec_hash(),
        qc.bls().members_sig.clone(),
        both_wrong.bls().members_sig.clone(),
    );
    assert_eq!(f.verify_on(&Roster::of(&[6]), &both_wrong, Some(SigPath::Mined)), Ok(()));
    // The right member: the quorum signature is still checked.
    assert_eq!(
        f.verify_on(&Roster::of(&[5]), &both_wrong, Some(SigPath::Mined)),
        Err(CommitmentError::Rejected(CommitmentReject::QuorumSignature))
    );
    // With no members the valid bit at 0 is rejected first; with that bit cleared (and minSize
    // 0) the missing member is.
    let p = f.params.consensus.llmq_mut(TEST).expect("configured");
    p.min_size = 0;
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        bits(1, &[]),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        bits(1, &[]),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(
        f.verify(&Roster::of(&[]), &qc, true),
        Err(CommitmentError::Rejected(CommitmentReject::NoMembers))
    );
    // Mined: Core's verdict on that path (D18).
    assert_eq!(f.verify_on(&Roster::of(&[]), &qc, Some(SigPath::Mined)), Ok(()));
}

/// A multi-member type whose `minSize` is 1 (regtest `-llmqtestparams 3:1`, or a devnet), with
/// one signer: Core's synchronous check is a secure aggregate over the one key, `ProcessBlock`'s
/// `BlsCheck` an insecure check of it (`llmq/utils.cpp` v24:561-579), so a plain signature and a
/// one-key secure aggregate each pass exactly one path. No signer at all fails both.
#[test]
fn one_signer_follows_each_paths_check() {
    let mut f = Fixture::new();
    let p = f.params.consensus.llmq_mut(TEST).expect("configured");
    p.min_size = 1;
    let roster = Roster::of(&[1, 2, 3]);
    let sync = Some(SigPath::Sync);
    let mined = Some(SigPath::Mined);
    // `sign`: the secure aggregate of the one signature, weighted by its key.
    let aggregate = commitment(&f.chain, &f.params, &[0], &[1]);
    assert_eq!(f.verify_on(&roster, &aggregate, sync), Ok(()));
    assert_eq!(f.verify_on(&roster, &aggregate, mined), REJECTED_MEMBERS);
    let mut plain = aggregate.clone();
    plain = P2pCommitment::with_objects(
        plain.version(),
        plain.llmq_type(),
        plain.quorum_hash(),
        plain.quorum_index(),
        plain.signers().clone(),
        plain.valid_members().clone(),
        plain.bls().quorum_public_key.clone(),
        plain.quorum_vvec_hash(),
        plain.bls().quorum_sig.clone(),
        BlsEagerSig::new(
            sig_value(&secret(1).sign_with(&commitment_hash(&plain), BlsSigId::Basic)),
            BlsSchemeKind::Basic,
        ),
    );
    assert_eq!(f.verify_on(&roster, &plain, sync), REJECTED_MEMBERS);
    assert_eq!(f.verify_on(&roster, &plain, mined), Ok(()));
    // Several signers: a secure aggregate on both paths.
    let two = commitment(&f.chain, &f.params, &[0, 2], &[1, 3]);
    assert_eq!(f.verify_on(&roster, &two, sync), Ok(()));
    assert_eq!(f.verify_on(&roster, &two, mined), Ok(()));
    // No signer (minSize 0): `VerifySecureAggregated` of no keys is false, and so is `BlsCheck`.
    let p = f.params.consensus.llmq_mut(TEST).expect("configured");
    p.min_size = 0;
    let mut none = plain.clone();
    none = P2pCommitment::with_objects(
        none.version(),
        none.llmq_type(),
        none.quorum_hash(),
        none.quorum_index(),
        bits(3, &[]),
        none.valid_members().clone(),
        none.bls().quorum_public_key.clone(),
        none.quorum_vvec_hash(),
        none.bls().quorum_sig.clone(),
        none.bls().members_sig.clone(),
    );
    assert_eq!(f.verify_on(&roster, &none, sync), REJECTED_MEMBERS);
    assert_eq!(f.verify_on(&roster, &none, mined), REJECTED_MEMBERS);
}

/// DIP0024 and V19 active everywhere.
struct RotationActive;

impl DeploymentView for RotationActive {
    fn active_after(&self, _: Option<BlockId>, d: Deployment) -> bool {
        matches!(d, Deployment::Buried(BuriedDeployment::V19 | BuriedDeployment::Dip0024))
    }
    fn active_at(&self, b: BlockId, d: Deployment) -> bool {
        self.active_after(Some(b), d)
    }
}

/// A rotated commitment (version 4, LLMQ_TEST_DIP0024): the index is the base's height modulo
/// `dkgInterval`, and the version needs DIP0024 active before the cycle.
#[test]
fn a_rotated_commitment_carries_its_index_and_version_4() {
    let f = Fixture::new();
    let rotated = LlmqType::LlmqTestDip0024;
    let params = *f.params.consensus.llmq(rotated).expect("configured");
    assert!(params.use_rotation);
    let base = BASE + 1;
    let index = base % u32::from(params.dkg_interval);
    assert_ne!(index, 0, "a base past the cycle's first block");
    let size = usize::from(params.size);
    let seeds: Vec<u8> = (1..=size as u8).collect();
    let mut qc = commitment(&f.chain, &f.params, &[0], &[1]);
    qc.set_version(4);
    qc = P2pCommitment::with_objects(
        qc.version(),
        rotated,
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        QuorumHash::from(*f.chain.hash(BlockId(base)).as_bytes()),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        Some(index as i16),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        bits(size, &(0..size).collect::<Vec<_>>()),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.signers().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    sign(&mut qc, &seeds, 99);
    let roster = Roster::of(&seeds);
    let verify = |deployments: &dyn DeploymentView, qc: &P2pCommitment| {
        f.with_ctx_under(deployments, |ctx, effects| {
            verify_commitment(ctx, &roster, qc, BlockId(base), Some(SigPath::Sync), effects)
        })
    };
    assert_eq!(verify(&RotationActive, &qc), Ok(()));
    let mut wrong_index = qc.clone();
    wrong_index = P2pCommitment::with_objects(
        wrong_index.version(),
        wrong_index.llmq_type(),
        wrong_index.quorum_hash(),
        Some(0),
        wrong_index.signers().clone(),
        wrong_index.valid_members().clone(),
        wrong_index.bls().quorum_public_key.clone(),
        wrong_index.quorum_vvec_hash(),
        wrong_index.bls().quorum_sig.clone(),
        wrong_index.bls().members_sig.clone(),
    );
    assert_eq!(
        verify(&RotationActive, &wrong_index),
        Err(CommitmentError::Rejected(CommitmentReject::QuorumIndex))
    );
    // DIP0024 inactive: the rotated type's commitment is version 3.
    assert_eq!(
        verify(&V19Only, &qc),
        Err(CommitmentError::Rejected(CommitmentReject::Version {
            found: 4,
            expected: 3
        }))
    );
}

/// V19 active after the blocks at and above a height.
struct V19From(u32);

impl DeploymentView for V19From {
    fn active_after(&self, b: Option<BlockId>, d: Deployment) -> bool {
        d == Deployment::Buried(BuriedDeployment::V19) && b.is_some_and(|b| b.0 >= self.0)
    }
    fn active_at(&self, b: BlockId, d: Deployment) -> bool {
        self.active_after(Some(b), d)
    }
}

/// The version reads V19 as active after the base, not at it: V19 activating in the block after
/// the base is version 3, in the block after that version 1. (Legacy-scheme signatures are
/// covered by the recorded pre-V19 commitments in node-l1, D15.)
#[test]
fn the_version_reads_v19_after_the_base() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let roster = Roster::of(&[1, 2, 3]);
    let verify = |deployments: &dyn DeploymentView, qc: &P2pCommitment| {
        f.with_ctx_under(deployments, |ctx, effects| {
            verify_commitment(ctx, &roster, qc, BlockId(BASE), None, effects)
        })
    };
    assert_eq!(verify(&V19From(BASE), &qc), Ok(()));
    assert_eq!(
        verify(&V19From(BASE + 1), &qc),
        Err(CommitmentError::Rejected(CommitmentReject::Version {
            found: 3,
            expected: 1
        }))
    );
    let mut legacy = qc.clone();
    legacy.set_version(1);
    assert_eq!(verify(&V19From(BASE + 1), &legacy), Ok(()));
}

/// `BuildCommitmentHash` serializes the key under the caller's scheme, and the bitset as Core's
/// `DYNBITSET`.
#[test]
fn the_commitment_hash_follows_cores_serialization() {
    let key = BlsEagerPk::new(pk_value(&secret(9).public_key()), BlsSchemeKind::Basic);
    let valid = bits(10, &[0, 3, 9]);
    let quorum_hash = QuorumHash::from([0x42; 32]);
    let vvec = [0x11; 32];
    let mut pre = vec![TEST.to_base()];
    pre.extend_from_slice(quorum_hash.as_bytes());
    pre.extend_from_slice(&[10, 0b0000_1001, 0b0000_0010]);
    let basic = [pre.clone(), key.to_bytes(BlsSchemeKind::Basic).to_vec(), vvec.to_vec()].concat();
    let legacy = [pre, key.to_bytes(BlsSchemeKind::Legacy).to_vec(), vvec.to_vec()].concat();
    let hash = |bls| build_commitment_hash(TEST, &quorum_hash, &valid, &key, &vvec, bls);
    assert_eq!(hash(BlsCtx::BASIC), dash_consensus::hash::sha256d(&basic));
    assert_eq!(hash(BlsCtx::LEGACY), dash_consensus::hash::sha256d(&legacy));
    assert_ne!(hash(BlsCtx::BASIC), hash(BlsCtx::LEGACY));
    // Padding bits a hand-built bitset holds are not serialized. base-sdk's `DynBitset::new`
    // refuses them since fda80b21 and nothing else builds a bitset, so none can be built.
    let mut padded = valid.data().clone();
    padded[1] |= 0b1111_1100;
    assert!(DynBitset::new(valid.num_bits(), padded).is_err());
}

#[test]
fn versions_follow_core() {
    assert_eq!(
        [
            commitment_version(false, false),
            commitment_version(true, false),
            commitment_version(false, true),
            commitment_version(true, true)
        ],
        [1, 2, 3, 4]
    );
}

/// The null commitment of LLMQ_TEST at `BASE`, as Core's `CFinalCommitment(params, quorumHash)`
/// builds it: sized bitsets, nothing set, invalid BLS fields.
fn null_commitment(f: &Fixture) -> P2pCommitment {
    let size = usize::from(f.params.consensus.llmq(TEST).expect("configured").size);
    P2pCommitment::with_objects(
        3,
        TEST,
        QuorumHash::from(*f.chain.hash(BlockId(BASE)).as_bytes()),
        None,
        bits(size, &[]),
        bits(size, &[]),
        BlsEagerPk::new(BlsPkValue::invalid(), BlsSchemeKind::Basic),
        QuorumVvecHash::from([0; 32]),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
        BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
    )
}

/// Quirk 36: `IsNull()` holds iff no bit of either bitset is set, the vvec hash is zero and none
/// of the three BLS fields is a valid object (`llmq/commitment.h` v24:118-131). A field that holds
/// bytes Core cannot read as a point or signature is invalid, so it still counts as null, and
/// `VerifyNull` (`llmq/commitment.cpp` v24:211-224) accepts it when the sizes match.
#[test]
fn quirk_36_null_commitment_iff_invalid() {
    let f = Fixture::new();
    let null = null_commitment(&f);
    assert!(null.is_null());
    assert!(verify_null(&f.params, &null, null.bls()));

    // Each field that Core counts makes the commitment non-null.
    let signed = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let size = null.signers().num_bits() as usize;
    let mut cases: Vec<(&str, P2pCommitment)> = Vec::new();
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        bits(size, &[0]),
        c.valid_members().clone(),
        c.bls().quorum_public_key.clone(),
        c.quorum_vvec_hash(),
        c.bls().quorum_sig.clone(),
        c.bls().members_sig.clone(),
    );
    cases.push(("a signer", c));
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        c.signers().clone(),
        bits(size, &[2]),
        c.bls().quorum_public_key.clone(),
        c.quorum_vvec_hash(),
        c.bls().quorum_sig.clone(),
        c.bls().members_sig.clone(),
    );
    cases.push(("a valid member", c));
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        c.signers().clone(),
        c.valid_members().clone(),
        signed.bls().quorum_public_key.clone(),
        c.quorum_vvec_hash(),
        c.bls().quorum_sig.clone(),
        c.bls().members_sig.clone(),
    );
    cases.push(("a valid quorum key", c));
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        c.signers().clone(),
        c.valid_members().clone(),
        c.bls().quorum_public_key.clone(),
        QuorumVvecHash::from([0x11; 32]),
        c.bls().quorum_sig.clone(),
        c.bls().members_sig.clone(),
    );
    cases.push(("a vvec hash", c));
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        c.signers().clone(),
        c.valid_members().clone(),
        c.bls().quorum_public_key.clone(),
        c.quorum_vvec_hash(),
        signed.bls().quorum_sig.clone(),
        c.bls().members_sig.clone(),
    );
    cases.push(("a valid quorum signature", c));
    let mut c = null.clone();
    c = P2pCommitment::with_objects(
        c.version(),
        c.llmq_type(),
        c.quorum_hash(),
        c.quorum_index(),
        c.signers().clone(),
        c.valid_members().clone(),
        c.bls().quorum_public_key.clone(),
        c.quorum_vvec_hash(),
        c.bls().quorum_sig.clone(),
        signed.bls().members_sig.clone(),
    );
    cases.push(("a valid members signature", c));
    for (how, c) in cases {
        assert!(!c.is_null(), "{how}");
        assert!(!verify_null(&f.params, &c, c.bls()), "{how}");
    }

    // A field canonical only in the other scheme reads as the invalid object (`bls/bls.h`
    // v24:190-199 `Reset()`s it; bytes canonical in neither throw "malleable BLS object"): still
    // null.
    let read = |pk: &[u8], sig: &[u8]| {
        let mut bytes = Vec::new();
        bytes.extend(3u16.to_le_bytes());
        bytes.push(TEST.to_base());
        bytes.extend(null.quorum_hash().as_bytes());
        bytes.extend([size as u8, 0, size as u8, 0]);
        bytes.extend(pk);
        bytes.extend([0; 32]);
        bytes.extend(sig);
        bytes.extend(sig);
        P2pCommitment::decode(&mut &bytes[..])
    };
    let pk = signed.bls().quorum_public_key.to_bytes(BlsSchemeKind::Legacy);
    let sig = signed.bls().quorum_sig.to_bytes(BlsSchemeKind::Legacy);
    let other_scheme = read(&pk, &sig).expect("a commitment");
    assert!(
        !other_scheme.bls().quorum_public_key.is_valid()
            && !other_scheme.bls().quorum_sig.is_valid()
    );
    assert!(other_scheme.is_null(), "a field of the other scheme is invalid");
    assert!(verify_null(&f.params, &other_scheme, other_scheme.bls()));
    assert!(read(&[0; 48], &[0; 96]).expect("a commitment").is_null());
    assert!(read(&[0xff; 48], &[0xff; 96]).is_err(), "malleable BLS object");

    // VerifyNull also needs the sizes, and a configured type.
    let mut short = null.clone();
    short = P2pCommitment::with_objects(
        short.version(),
        short.llmq_type(),
        short.quorum_hash(),
        short.quorum_index(),
        bits(size - 1, &[]),
        short.valid_members().clone(),
        short.bls().quorum_public_key.clone(),
        short.quorum_vvec_hash(),
        short.bls().quorum_sig.clone(),
        short.bls().members_sig.clone(),
    );
    assert!(short.is_null() && !verify_null(&f.params, &short, short.bls()));
    let mut unknown = null.clone();
    unknown = P2pCommitment::with_objects(
        unknown.version(),
        LlmqType::from_base(0xee),
        unknown.quorum_hash(),
        unknown.quorum_index(),
        unknown.signers().clone(),
        unknown.valid_members().clone(),
        unknown.bls().quorum_public_key.clone(),
        unknown.quorum_vvec_hash(),
        unknown.bls().quorum_sig.clone(),
        unknown.bls().members_sig.clone(),
    );
    assert!(unknown.is_null() && !verify_null(&f.params, &unknown, unknown.bls()));
}

/// Quirk 20: the version a commitment must carry follows its quorum base block
/// (`DeploymentActiveAfter(base, V19)`, `llmq/commitment.cpp` v24:131), while the public-key
/// bytes `BuildCommitmentHash` hashes follow the global scheme (`hw << pubKey`, v24:312-325). A
/// quorum based before V19 carries legacy version 1, yet with V19 active at the tip its
/// signatures are over the key's basic bytes.
#[test]
fn quirk_20_commitment_version_and_hash_scheme() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let verify = |deployments: &dyn DeploymentView, qc: &P2pCommitment| {
        f.with_ctx_under(deployments, |ctx, effects| {
            verify_commitment(ctx, &roster, qc, BlockId(BASE), Some(SigPath::Sync), effects)
        })
    };
    // Signed over the basic bytes of the key, the global scheme of the context; the version is
    // not hashed.
    let mut legacy = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    legacy.set_version(1);
    assert_eq!(verify(&V19From(BASE + 1), &legacy), Ok(()));
    // The same version at a base where V19 is active is wrong.
    assert_eq!(
        verify(&V19From(BASE), &legacy),
        Err(CommitmentError::Rejected(CommitmentReject::Version {
            found: 1,
            expected: 3
        }))
    );
    // Signed over the key's legacy bytes, the scheme of its version, it does not verify.
    let legacy_hash = build_commitment_hash(
        legacy.llmq_type(),
        &legacy.quorum_hash(),
        legacy.valid_members(),
        legacy.bls().quorum_public_key,
        legacy.quorum_vvec_hash().as_bytes(),
        BlsCtx::LEGACY,
    );
    assert_ne!(legacy_hash, commitment_hash(&legacy));
    let mut by_version = legacy.clone();
    sign_over(&mut by_version, legacy_hash, &[1, 2], 99);
    assert_eq!(verify(&V19From(BASE + 1), &by_version), REJECTED_MEMBERS);
}

/// `verify_mined_signatures` alone, the signature phase of `ProcessBlock`'s `fBLSChecks`
/// (LQ2 D11): a good commitment passes, a bad members or quorum signature is rejected, and an
/// unconfigured type is the no-queue `true`.
#[test]
fn verify_mined_signatures_checks_both_signatures() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let mined = |qc: &P2pCommitment| {
        f.with_ctx(|ctx, effects| verify_mined_signatures(ctx, &roster, qc, BlockId(BASE), effects))
    };
    let mut qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    assert_eq!(mined(&qc), Ok(()));
    sign(&mut qc, &[1, 3], 99);
    assert!(matches!(mined(&qc), Err(CommitmentError::Rejected(_))));
    let mut quorum = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    sign(&mut quorum, &[1, 2], 98);
    assert!(matches!(mined(&quorum), Err(CommitmentError::Rejected(_))));
    qc = P2pCommitment::with_objects(
        qc.version(),
        LlmqType::Llmq400_60,
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(mined(&qc), Ok(()));
}

/// `BlsCheck`'s accessors give back what it was built from (BS11b's batch reads them), and its
/// verdict is Core's `BlsCheck::operator()` (`utils.cpp` v24:561-579), an unsure failure none.
#[test]
fn a_bls_check_reads_back() {
    let hash = [7; 32];
    let sig = sig_value(&secret(1).sign_with(&hash, BlsSigId::Basic));
    let keys = vec![pk_value(&secret(1).public_key()), pk_value(&secret(2).public_key())];
    let reject = CommitmentReject::MembersSignature;
    let q = QuorumHash::from([0; 32]);
    let check =
        BlsCheck::new(sig.clone(), keys.clone(), hash, BlsSchemeKind::Legacy, q, reject, true);
    assert_eq!(check.sig(), &sig);
    assert_eq!(check.keys(), &keys[..]);
    assert_eq!(check.msg_hash(), &hash);
    assert_eq!(check.scheme(), BlsSchemeKind::Legacy);
    assert!(check.is_unsure());
    assert_eq!(check.reject(), reject);
    let one = |key: usize, unsure: bool| {
        let keys = vec![keys[key].clone()];
        BlsCheck::new(sig.clone(), keys, hash, BlsSchemeKind::Basic, q, reject, unsure).verdict()
    };
    assert_eq!(one(0, false), BlsVerdict::Valid);
    assert_eq!(one(1, false), BlsVerdict::Invalid);
    assert_eq!(one(1, true), BlsVerdict::Unsupported);
    assert!(!BlsCheck::new(sig, vec![], hash, BlsSchemeKind::Basic, q, reject, false).is_unsure());
}

/// BL-843 T1: a failing check's line is Core's id string (`commitment.cpp` v24:83-84, :96), the
/// quorum hash in `uint256::ToString`'s byte order, and `utils.cpp` v24:573-577's suffix when
/// there is no key.
#[test]
fn a_bls_check_failure_line_is_cores() {
    let mut bytes = [0; 32];
    bytes[0] = 0x01;
    bytes[1] = 0x23;
    bytes[31] = 0xab;
    let q = QuorumHash::from(bytes);
    let line = |keys: Vec<BlsPkValue>, reject| {
        let sig = BlsSigValue::invalid();
        BlsCheck::new(sig, keys, [0; 32], BlsSchemeKind::Basic, q, reject, false).failure_line()
    };
    let key = pk_value(&secret(1).public_key());
    let hex = "ab00000000000000000000000000000000000000000000000000000000002301";
    assert_eq!(
        line(vec![key.clone(), key.clone()], CommitmentReject::MembersSignature),
        format!("CFinalCommitment -- q[{hex}] invalid aggregated members signature")
    );
    assert_eq!(
        line(vec![key], CommitmentReject::QuorumSignature),
        format!("CFinalCommitment -- q[{hex}] invalid quorum signature")
    );
    assert_eq!(
        line(vec![], CommitmentReject::QuorumSignature),
        format!(
            "CFinalCommitment -- q[{hex}] invalid quorum signature - no public keys are provided"
        )
    );
}

/// LQ3b-1: a mined commitment's key is `verify_quorum`'s value wherever the commitment verifies.
#[test]
fn a_mined_key_equals_the_verified_one() {
    let f = Fixture::new();
    let qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let verified = f.verify_quorum(&Roster::of(&[1, 2, 3]), &qc).expect("verified");
    assert_eq!(VerifiedQuorum::mined(&qc.clone()), verified);
    let scanned = crate::locks::ScannedQuorum::mined(BlockId(BASE), &qc.clone());
    assert_eq!(scanned, crate::locks::ScannedQuorum::verified(BlockId(BASE), verified));
}

/// LQ3b-1: the key is taken as Core takes `qc->quorumPublicKey`, with no check of the commitment:
/// one whose signatures fail (as one connected under `-assumevalid` may) still gives its key, and
/// the identity is the commitment's own.
#[test]
fn a_mined_key_is_the_commitments_unchecked() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let mut qc = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    sign(&mut qc, &[1, 2], 98);
    assert!(matches!(f.verify_quorum(&roster, &qc), Err(CommitmentError::Rejected(_))));
    qc = P2pCommitment::with_objects(
        qc.version(),
        LlmqType::Llmq400_60,
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        Some(1),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    let reads = roster.reads.get();
    let mined = VerifiedQuorum::mined(&qc.clone());
    assert_eq!(roster.reads.get(), reads, "no member is read");
    assert_eq!(mined.public_key(), qc.bls().quorum_public_key.value());
    assert_eq!(mined.quorum_hash(), &qc.quorum_hash());
    assert_eq!(mined.llmq_type(), LlmqType::Llmq400_60);
    assert_eq!(mined.quorum_index(), 1);
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        None,
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    assert_eq!(VerifiedQuorum::mined(&qc.clone()).quorum_index(), 0, "Core's default");
}

/// A final commitment payload around `qc`, decoded with its side-car.
fn side_car(qc: &P2pCommitment) -> dash_consensus::primitives::CorePayload {
    let mut extra = Vec::new();
    extra.extend(1u16.to_le_bytes());
    extra.extend((BASE + 10).to_le_bytes());
    dash_consensus::primitives::write_commitment(qc, &mut extra);
    dash_consensus::primitives::CorePayload::decode(
        dash_primitives::TxType::QuorumCommitment,
        &extra,
    )
    .expect("decodes")
}

/// The commitment of a final commitment payload.
fn payload_qc(d: &dash_consensus::primitives::CorePayload) -> &P2pCommitment {
    d.commitment().expect("a final commitment payload")
}

/// `qc` with each BLS field given replaced.
fn with_bls(
    qc: &P2pCommitment,
    quorum_public_key: Option<&BlsEagerPk>,
    quorum_sig: Option<&BlsEagerSig>,
    members_sig: Option<&BlsEagerSig>,
) -> P2pCommitment {
    P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        quorum_public_key.unwrap_or(qc.bls().quorum_public_key).clone(),
        qc.quorum_vvec_hash(),
        quorum_sig.unwrap_or(qc.bls().quorum_sig).clone(),
        members_sig.unwrap_or(qc.bls().members_sig).clone(),
    )
}

/// The outcome of each verify path, with the effects it emitted: `Verify` on `None`, `Sync` and
/// `Mined`, then the mined queue.
type PathOutcomes = (Vec<(Option<usize>, Result<(), CommitmentError<()>>, String)>, String);

/// T6 Q-2b: every verify path on `qc`, read through the side-car of `from`'s payload, gives what
/// the wrapper gives on `from`'s own fields. `from` differs from `qc` in its BLS fields at most,
/// so a path that read `qc`'s own fields instead of the side-car's would differ.
fn assert_follows_side_car<M: QuorumMemberSource<Entry = Arc<Member>, Error = ()>>(
    f: &Fixture,
    roster: &M,
    qc: &P2pCommitment,
    from: &P2pCommitment,
) -> PathOutcomes {
    let (qc_payload, from_payload) = (side_car(qc), side_car(from));
    let (qc, from) = (payload_qc(&qc_payload), payload_qc(&from_payload));
    let fields = from_payload.commitment_bls().expect("a commitment");
    let paths = |side_car: bool| -> PathOutcomes {
        let verdicts = [None, Some(SigPath::Sync), Some(SigPath::Mined)]
            .into_iter()
            .map(|sigs| {
                f.with_ctx(|ctx, e| {
                    let (count, verdict) = if side_car {
                        verify_commitment_counted_with(
                            ctx,
                            roster,
                            qc,
                            fields,
                            BlockId(BASE),
                            sigs,
                            e,
                        )
                    } else {
                        verify_commitment_counted(ctx, roster, from, BlockId(BASE), sigs, e)
                    };
                    (count, verdict, format!("{e:?}"))
                })
            })
            .collect();
        let queued = f.with_ctx(|ctx, e| {
            let mut queue = Vec::new();
            let members = if side_car {
                queue_mined_signatures_with(ctx, roster, qc, fields, BlockId(BASE), e, &mut queue)
            } else {
                queue_mined_signatures(ctx, roster, from, BlockId(BASE), e, &mut queue)
            };
            format!("{members:?} {queue:?} {e:?}")
        });
        (verdicts, queued)
    };
    let wrapper = paths(false);
    assert_eq!(paths(true), wrapper);
    wrapper
}

/// T6 Q-2b: the side-car decides every verify path. Its own fields give the wrapper's result on
/// a valid commitment, ones whose signatures fail and a null one; another commitment's signatures
/// or an invalid object in any one field give what the wrapper gives on that commitment, so no
/// path reads the commitment's own fields. The single-member path is covered the same way.
#[test]
fn the_side_car_decides_every_verify_path() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let valid = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let mut bad_quorum_sig = valid.clone();
    sign(&mut bad_quorum_sig, &[1, 2], 98);
    let mut both_bad = valid.clone();
    sign(&mut both_bad, &[1, 3], 98);
    let null = null_commitment(&f);
    for qc in [&valid, &bad_quorum_sig, &both_bad, &null] {
        assert_follows_side_car(&f, &roster, qc, qc);
    }
    let rejected = |r| Err(CommitmentError::Rejected(r));
    let (verdicts, _) = assert_follows_side_car(&f, &roster, &valid, &bad_quorum_sig);
    assert_eq!(verdicts[1].1, rejected(CommitmentReject::QuorumSignature));
    let (verdicts, _) = assert_follows_side_car(&f, &roster, &valid, &both_bad);
    assert_eq!(verdicts[1].1, rejected(CommitmentReject::MembersSignature));
    let (verdicts, _) = assert_follows_side_car(&f, &roster, &bad_quorum_sig, &valid);
    assert_eq!(verdicts[1].1, Ok(()));
    // Another valid quorum key, both signatures over the hash it gives: every check reads the
    // side-car's key, the commitment hash included.
    let other_key = BlsEagerPk::new(pk_value(&secret(98).public_key()), BlsSchemeKind::Basic);
    let mut rekeyed = with_bls(&valid, Some(&other_key), None, None);
    sign(&mut rekeyed, &[1, 2], 98);
    let (verdicts, _) = assert_follows_side_car(&f, &roster, &valid, &rekeyed);
    for (_, verdict, _) in &verdicts {
        assert_eq!(verdict, &Ok(()));
    }
    // An invalid object in one field: each of `Verify`'s three validity checks.
    let invalid_pk = with_bls(&valid, Some(null.bls().quorum_public_key), None, None);
    let invalid_members = with_bls(&valid, None, None, Some(null.bls().members_sig));
    let invalid_quorum = with_bls(&valid, None, Some(null.bls().quorum_sig), None);
    for (from, reject) in [
        (&invalid_pk, CommitmentReject::QuorumPublicKey),
        (&invalid_members, CommitmentReject::MembersSigObject),
        (&invalid_quorum, CommitmentReject::QuorumSigObject),
    ] {
        let (verdicts, _) = assert_follows_side_car(&f, &roster, &valid, from);
        for (_, verdict, _) in &verdicts {
            assert_eq!(verdict, &rejected(reject), "{reject:?}");
        }
    }

    // The single-member path: the member's plain signature, checked at once.
    let (f, one) = single_member();
    let member = Roster::of(&[5]);
    let (verdicts, _) = assert_follows_side_car(&f, &member, &one, &one);
    assert_eq!(verdicts[1].1, Ok(()));
    let (verdicts, _) = assert_follows_side_car(&f, &Roster::of(&[6]), &one, &one);
    assert_eq!(verdicts[1].1, rejected(CommitmentReject::MemberSignature));
    let other = with_bls(&one, None, None, Some(valid.bls().members_sig));
    let (verdicts, _) = assert_follows_side_car(&f, &member, &one, &other);
    assert_eq!(verdicts[1].1, rejected(CommitmentReject::MemberSignature));
}

/// T6 Q-3: [`verify_quorum_with`] on `qc` with the side-car of `from`'s payload gives, on both
/// signature paths, the quorum (key included) and effects [`verify_quorum`] gives on `from`.
fn assert_quorum_follows_side_car(
    f: &Fixture,
    roster: &Roster,
    qc: &P2pCommitment,
    from: &P2pCommitment,
) -> Result<VerifiedQuorum, CommitmentError<()>> {
    let (qc_payload, from_payload) = (side_car(qc), side_car(from));
    let (qc, from) = (payload_qc(&qc_payload), payload_qc(&from_payload));
    let fields = from_payload.commitment_bls().expect("a commitment");
    let mut sync = None;
    for path in [SigPath::Sync, SigPath::Mined] {
        let run = |side_car: bool| {
            f.with_ctx(|ctx, e| {
                let quorum = if side_car {
                    verify_quorum_with(ctx, roster, qc, fields, BlockId(BASE), path, e)
                } else {
                    verify_quorum(ctx, roster, from, BlockId(BASE), path, e)
                };
                (quorum, format!("{e:?}"))
            })
        };
        let wrapper = run(false);
        assert_eq!(run(true), wrapper, "{path:?}");
        sync.get_or_insert(wrapper.0);
    }
    sync.expect("the sync path ran")
}

/// T6 Q-3: the quorum `verify_quorum_with` returns follows its side-car. Another valid quorum
/// key gives a quorum with that key; another commitment's signatures, or an invalid object in
/// one field, give that commitment's rejection.
#[test]
fn the_verified_quorum_follows_its_side_car() {
    let f = Fixture::new();
    let roster = Roster::of(&[1, 2, 3]);
    let valid = commitment(&f.chain, &f.params, &[0, 1], &[1, 2]);
    let own = assert_quorum_follows_side_car(&f, &roster, &valid, &valid).expect("verified");
    assert_eq!(own.public_key(), valid.bls().quorum_public_key.value());
    let other_key = BlsEagerPk::new(pk_value(&secret(98).public_key()), BlsSchemeKind::Basic);
    let mut rekeyed = with_bls(&valid, Some(&other_key), None, None);
    sign(&mut rekeyed, &[1, 2], 98);
    let quorum = assert_quorum_follows_side_car(&f, &roster, &valid, &rekeyed).expect("verified");
    assert_eq!(quorum.public_key(), other_key.value());
    assert_ne!(quorum.public_key(), own.public_key());
    let rejected = |r| Err(CommitmentError::Rejected(r));
    let mut bad_quorum_sig = valid.clone();
    sign(&mut bad_quorum_sig, &[1, 2], 98);
    let null = null_commitment(&f);
    for (from, reject) in [
        (bad_quorum_sig, CommitmentReject::QuorumSignature),
        (
            with_bls(&valid, Some(null.bls().quorum_public_key), None, None),
            CommitmentReject::QuorumPublicKey,
        ),
        (
            with_bls(&valid, None, None, Some(null.bls().members_sig)),
            CommitmentReject::MembersSigObject,
        ),
        (
            with_bls(&valid, None, Some(null.bls().quorum_sig), None),
            CommitmentReject::QuorumSigObject,
        ),
    ] {
        assert_eq!(
            assert_quorum_follows_side_car(&f, &roster, &valid, &from),
            rejected(reject),
            "{reject:?}"
        );
    }
}
