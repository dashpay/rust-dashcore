//! BL-647: H4's step 6 runs a block's mined-commitment signature checks on the runner its
//! `NodeEvoParts` give (Core's `m_bls_queue`, LQ2 D11), and `BlsCheckQueue` at any thread count
//! gives what `SerialBlsChecks` gives on dashd's masternode network: the same verdicts, reasons
//! and rows, with signatures failing beside a structural failure, an unknown base or a
//! second bad signature (`llmq/blockprocessor.cpp` v24:267-290).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dash_chain::Status;
use dash_consensus::coins::CoinsView;
use dash_consensus::primitives::{P2pCommitment, commitment_bls_scheme};
use dash_consensus::primitives::{Tx, TxRef, write_commitment};
use dash_consensus::tx::TRANSACTION_QUORUM_COMMITMENT;
use dash_consensus::{Block, TxValidationError};
use dash_dml::specialtx::QuorumSeams;
use dash_evo::llmq::{BlsCheck, BlsCheckRunner, BlsVerdict, CommitmentReject, SerialBlsChecks};
use dash_pkc::bls::{BlsPkBytes, BlsScChia, BlsScIetf};
use dash_primitives::{BlockHash, CoinbaseCommitment, QuorumHash, TxType};

use super::evo_chain::{OpenSeams, QC_CHAIN, decode, linked, node_config_with, qc_chain_params};
use super::node_evo::qc_tx;
use super::support::{CheckedAt, Mined, Rig, RigConfig, mine_version};
use crate::chain::{Fatal, RecordingAbort};
use crate::checkqueue::bls::BlsCheckQueue;
use crate::connect::{NodeHelper, SpecialTxFailure};
use crate::evo::cl::AttemptClVerifier;
use crate::evo::ev1::{DmlChecks, Ev1Checks, SpecialTxCtx};
use crate::store::CoinsReadError;

/// The recording's mining blocks to its fourth: `llmq_test` at 227 and 251, `llmq_test_dip0024`
/// at 228 and 252 (two commitments there, quorum indexes 0 and 1).
const MINING: [u32; 4] = [227, 228, 251, 252];
/// A rotated mining block, and the end of the runs.
const ROTATED: u32 = 228;
const END: u32 = 252;

/// A runner that counts its calls, those with checks, and the checks, then runs them on `inner`.
struct Counting {
    inner: Arc<dyn BlsCheckRunner + Send + Sync>,
    calls: AtomicUsize,
    with_checks: AtomicUsize,
    checks: AtomicUsize,
}

impl BlsCheckRunner for Counting {
    fn run(&self, checks: Vec<BlsCheck>) -> BlsVerdict {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.with_checks.fetch_add(usize::from(!checks.is_empty()), Ordering::Relaxed);
        self.checks.fetch_add(checks.len(), Ordering::Relaxed);
        self.inner.run(checks)
    }
}

/// Serial checks, then the queue at 0, 1, 3 and 8 threads.
fn runners() -> Vec<(String, Arc<dyn BlsCheckRunner + Send + Sync>)> {
    let mut all: Vec<(String, Arc<dyn BlsCheckRunner + Send + Sync>)> =
        vec![("serial".to_owned(), Arc::new(SerialBlsChecks))];
    for threads in [0, 1, 3, 8] {
        let queue = BlsCheckQueue::new(threads).expect("the threads");
        all.push((format!("queue({threads})"), Arc::new(queue)));
    }
    all
}

/// The node's EV1 checks, but step 4 passes the type-6 transactions of the block `skip`, so
/// step 6 judges commitments step 4 would refuse first.
struct SkipQcAt(Option<BlockHash>);

impl Ev1Checks for SkipQcAt {
    type Payloads<'b> = <DmlChecks as Ev1Checks>::Payloads<'b>;

    fn payloads<'b>(&self, block: &'b Block) -> Self::Payloads<'b> {
        DmlChecks.payloads(block)
    }

    fn check_cbtx(
        &self,
        block: &Block,
        payloads: &Self::Payloads<'_>,
        cx: SpecialTxCtx<'_>,
    ) -> Result<Result<CoinbaseCommitment, SpecialTxFailure>, Fatal> {
        DmlChecks.check_cbtx(block, payloads, cx)
    }

    fn check_tx<'a>(
        &self,
        block: &Block,
        payloads: &Self::Payloads<'_>,
        i: usize,
        cx: SpecialTxCtx<'a>,
        quorum: Option<QuorumSeams<'a>>,
    ) -> Result<Result<(), SpecialTxFailure>, Fatal> {
        let tx = &block.txs()[i];
        if Some(block.hash()) == self.0 && tx.tx_type() == TxType::QuorumCommitment {
            return Ok(Ok(()));
        }
        DmlChecks.check_tx(block, payloads, i, cx, quorum)
    }

    fn shared_collateral_spends(
        &self,
        tx: &Tx,
        view: &dyn CoinsView<Error = CoinsReadError>,
    ) -> Result<Result<(), TxValidationError>, Fatal> {
        DmlChecks.shared_collateral_spends(tx, view)
    }
}

/// One block's submit: whether it is valid in V's index and the `BlockChecked` states it got.
type Outcome = (u32, bool, String);
/// An `AbortNode` report: its log message and user message.
type Report = (String, Option<String>);
/// A runner's calls, calls with checks, and checks.
type Calls = (usize, usize, usize);
/// A runner's name and its lines for [`ROTATED`] ([`Ran::lines`]).
type RunnerLines = (String, Vec<String>);

/// What a run gives: each submitted block's outcome, the engine's rows and the layer's live mined
/// keys at the end, the abort reports, the runner's calls and checks, and the lines naming
/// [`ROTATED`]'s quorums or its failure ([`rotated_lines`]).
struct Ran {
    outcomes: Vec<Outcome>,
    stored: String,
    mined: Vec<Vec<u8>>,
    reports: Vec<Report>,
    calls: Calls,
    lines: Vec<String>,
    /// V's lines of [`ROTATED`]'s connect on the mined-commitment path ([`is_path_line`]).
    path: Vec<String>,
    /// [`ROTATED`] as submitted.
    rotated: Arc<Block>,
}

/// A line of the mined-commitment path (LQ2 D25, D26), or `ConnectBlock`'s failure line.
fn is_path_line(line: &str) -> bool {
    line.starts_with("CFinalCommitment")
        || line.starts_with("[ProcessBlock] ")
        || line.starts_with("ProcessCommitment -- ")
        || line.starts_with("ConnectBlock(DASH): ")
}

/// Held by the tests that fail a commitment at [`ROTATED`], so that the lines naming its quorums
/// are one run's (BL-843).
static ROTATED_LINES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `hash` as Core's `uint256::ToString` prints it.
fn core_hex(hash: &QuorumHash) -> String {
    hash.as_bytes().iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// The check lines logged so far that name `block`'s quorums (`CFinalCommitment -- q[…] invalid
/// …`, not `VALID QUORUM`), or that are `ConnectBlock`'s `ProcessSpecialTxsInBlock` failure line
/// for it, in order.
fn rotated_lines(block: &Mined) -> Vec<String> {
    let quorums: Vec<String> = commitments(&block.block)
        .iter()
        .map(|(_, qc)| format!("CFinalCommitment -- q[{}]", core_hex(&qc.quorum_hash())))
        .collect();
    let failed =
        format!("ConnectBlock(DASH): ProcessSpecialTxsInBlock for block {} ", block.hash());
    super::support::lines_where(|l| {
        l.starts_with(&failed)
            || (l.contains("] invalid ") && quorums.iter().any(|q| l.starts_with(q.as_str())))
    })
}

/// The recording to [`END`], `edit` applied (each edited block mined again on its parent),
/// submitted to a node V on `runner` with the node's EV1 checks (step 4 passing the type-6
/// transactions of the edited [`ROTATED`] when `skip`), until the first block V does not connect,
/// or the block at `stops`, whose connect stops V.
fn run(
    runner: Arc<dyn BlsCheckRunner + Send + Sync>,
    skip: bool,
    stops: Option<u32>,
    edit: &dyn Fn(&Mined) -> Option<Vec<TxRef>>,
) -> Ran {
    let p = qc_chain_params();
    let genesis = Mined::genesis(&p);
    let mut blocks = linked(&genesis, decode(QC_CHAIN));
    blocks.truncate(END as usize);
    let mut prev = genesis.hash();
    for m in &mut blocks {
        if m.block.header().prev_hash() != prev {
            break;
        }
        if let Some(txs) = edit(m) {
            let raw = m.block.header().raw();
            m.block = mine_version(&p, prev, raw.time(), txs, raw.version());
        }
        prev = m.hash();
    }
    let skip = skip.then(|| blocks[ROTATED as usize - 1].hash());
    super::support::install_accept_log();
    let logged_before = rotated_lines(&blocks[ROTATED as usize - 1]).len();
    let last = blocks.iter().map(|m| i64::from(m.time())).max().expect("blocks");
    let counting = Arc::new(Counting {
        inner: runner,
        calls: AtomicUsize::new(0),
        with_checks: AtomicUsize::new(0),
        checks: AtomicUsize::new(0),
    });
    let seams = OpenSeams {
        ev1: SkipQcAt(skip),
        cl: Box::new(AttemptClVerifier::default()),
        helper: Box::new(NodeHelper),
        blocks: Box::new(|b| b),
        bls_checks: counting.clone(),
        // Core's nesting: the BLS control inside a threaded script control.
        script_threads: 3,
        effect_probe: None,
    };
    let after_genesis = last - i64::from(genesis.time()) + 86_400;
    let (cfg, kept) = node_config_with(p, after_genesis, RigConfig::default(), seams);
    let rig = Rig::with(cfg);
    let checked = CheckedAt::on(&rig.signals, Arc::new(RecordingAbort::default()));
    let mut outcomes = Vec::new();
    let mut path = Vec::new();
    for m in &blocks {
        let before = super::support::lines_on(rig.v_thread()).len();
        if stops == Some(m.height) {
            rig.submit_stopping(m, "the reasonless refusal stops V");
            outcomes.push((m.height, false, String::new()));
            break;
        }
        let r = rig.submit(m);
        let valid = r.accepted
            && r.state.is_valid()
            && !rig.status(m).has(Status::FAILED_MASK)
            && rig.status(m).is_valid(Status::VALID_SCRIPTS);
        let states: Vec<String> =
            checked.calls_for(m.hash()).iter().map(|c| format!("{:?}", c.state)).collect();
        outcomes.push((m.height, valid, states.join("; ")));
        if m.height == ROTATED {
            path = super::support::lines_on(rig.v_thread()).split_off(before);
            path.retain(|l| is_path_line(l));
        }
        if !valid {
            break;
        }
    }
    if stops.is_none() {
        kept.assert_no_abort(&rig);
    }
    let lines = rotated_lines(&blocks[ROTATED as usize - 1]).split_off(logged_before);
    Ran {
        outcomes,
        stored: format!("{:?}", kept.stored().0),
        mined: kept.resident_mined(),
        reports: kept.reports(),
        calls: (
            counting.calls.load(Ordering::Relaxed),
            counting.with_checks.load(Ordering::Relaxed),
            counting.checks.load(Ordering::Relaxed),
        ),
        lines,
        path,
        rotated: blocks[ROTATED as usize - 1].block.clone(),
    }
}

/// The non-null commitments of `block`'s type-6 transactions, by transaction index.
fn commitments(block: &Block) -> Vec<(usize, P2pCommitment)> {
    let mut out = Vec::new();
    for (i, tx) in block.txs().iter().enumerate() {
        if let Some(Ok(d)) = tx.payload()
            && let Some(qc) = d.commitment()
            && !qc.is_null()
        {
            out.push((i, qc.clone()));
        }
    }
    out
}

/// What a test changes of a commitment: its quorum hash and index, and either signature, the
/// rest kept.
#[derive(Default)]
struct Change {
    quorum_hash: Option<QuorumHash>,
    quorum_index: Option<i16>,
    quorum_sig_from_members: bool,
    members_sig_from_quorum: bool,
}

fn changed(qc: &P2pCommitment, c: &Change) -> P2pCommitment {
    let quorum_sig = if c.quorum_sig_from_members {
        qc.bls().members_sig
    } else {
        qc.bls().quorum_sig
    }
    .clone();
    let members_sig = if c.members_sig_from_quorum {
        qc.bls().quorum_sig
    } else {
        qc.bls().members_sig
    }
    .clone();
    let changed = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        c.quorum_hash.unwrap_or(qc.quorum_hash()),
        c.quorum_index.or(qc.quorum_index()),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        qc.quorum_vvec_hash(),
        quorum_sig,
        members_sig,
    );
    assert!(!changed.is_null());
    changed
}

/// [`ROTATED`]'s transactions with its two commitments (quorum indexes 0 and 1, in that order)
/// changed by `first` and `second`.
fn rotated(first: Change, second: Change) -> impl Fn(&Mined) -> Option<Vec<TxRef>> {
    move |m: &Mined| {
        if m.height != ROTATED {
            return None;
        }
        let qcs = commitments(&m.block);
        assert_eq!(qcs.len(), 2, "two commitments at {ROTATED}");
        let mut txs = m.block.txs().to_vec();
        for ((i, qc), change) in qcs.iter().zip([&first, &second]) {
            txs[*i] = qc_tx(m.height, &changed(qc, change));
        }
        Some(txs)
    }
}

/// Every runner's outcomes, rows, mined keys and abort reports are serial's; returns serial's
/// outcomes and reports, each runner's calls and checks, and each runner's lines for
/// [`ROTATED`] ([`Ran::lines`]).
fn same_as_serial(
    skip: bool,
    stops: Option<u32>,
    edit: &dyn Fn(&Mined) -> Option<Vec<TxRef>>,
) -> (Vec<Outcome>, Vec<Report>, Vec<Calls>, Vec<RunnerLines>) {
    let mut serial: Option<Ran> = None;
    let mut counts = Vec::new();
    let mut lines = Vec::new();
    for (name, runner) in runners() {
        let mut ran = run(runner, skip, stops, edit);
        counts.push(ran.calls);
        lines.push((name.clone(), std::mem::take(&mut ran.lines)));
        match &serial {
            None => serial = Some(ran),
            Some(want) => {
                assert_eq!(ran.outcomes, want.outcomes, "{name} against serial");
                assert_eq!(ran.mined, want.mined, "{name}'s mined keys");
                assert_eq!(ran.reports, want.reports, "{name}'s abort reports");
                assert!(ran.stored == want.stored, "{name}'s rows differ from serial's");
            }
        }
    }
    let serial = serial.expect("serial ran");
    (serial.outcomes, serial.reports, counts, lines)
}

/// [`ROTATED`]'s commitments, quorum index 0 then 1.
fn rotated_commitments() -> Vec<P2pCommitment> {
    let p = qc_chain_params();
    let blocks = linked(&Mined::genesis(&p), decode(QC_CHAIN));
    commitments(&blocks[ROTATED as usize - 1].block).into_iter().map(|(_, qc)| qc).collect()
}

/// Core's `-debug=llmq` line for `qc`'s check failing with `reject` (`commitment.cpp` v24:83-84,
/// :96).
fn core_line(qc: &P2pCommitment, reject: CommitmentReject) -> String {
    format!("CFinalCommitment -- q[{}] {reject}", core_hex(&qc.quorum_hash()))
}

/// BL-843 T4: each queue's lines for [`ROTATED`], whose failing checks log `failing`'s lines.
/// Without threads the queue logs Core's line at `-parbls=1` alone, `first`; with them, at most
/// one line per thread, from `failing`, every one when one fails (BL-843 §2.2). Every line comes
/// before `ConnectBlock`'s failure line, which ends the lines.
fn assert_rotated_lines(lines: &[RunnerLines], failing: &[String], first: &str) {
    for (name, lines) in lines {
        let Some(threads) = name.strip_prefix("queue(").and_then(|n| n.strip_suffix(')')) else {
            continue;
        };
        let threads: usize = threads.parse().expect("a count");
        let (connect, checks) = lines.split_last().expect("lines");
        assert!(connect.starts_with("ConnectBlock(DASH): "), "{name}: {lines:#?}");
        if threads == 0 {
            assert_eq!(checks, [first], "{name}");
            continue;
        }
        super::support::assert_line_rule(name, checks, failing, threads + 1);
    }
}

/// The last block submitted: its height, whether V connected it, and its `BlockChecked` states.
fn last(outcomes: &[Outcome]) -> (u32, bool, &str) {
    let (h, valid, states) = outcomes.last().expect("a block");
    (*h, *valid, states)
}

/// (a) The recording connects whole on every runner, with the same states, rows and mined keys.
/// Each block from DIP0003 makes one runner call, a mining block's with two checks per non-null
/// commitment, the members aggregate and the quorum signature.
#[test]
fn every_runner_connects_the_mining_blocks_as_serial() {
    let (got, _, counts, _) = same_as_serial(false, None, &|_| None);
    assert_eq!(got.len(), END as usize);
    assert!(got.iter().all(|(_, valid, _)| *valid), "{got:?}");
    let want = (END as usize - 1, MINING.len(), 2 + 4 + 2 + 4);
    assert!(counts.iter().all(|&c| c == want), "{counts:?}");
}

/// (b) The signature phase comes before `ProcessCommitment`: a commitment at quorum index 1 whose
/// quorum is index 0's (signatures intact, so `bad-qc-block` alone), and after it one with a
/// bad quorum signature, is `bad-qc-invalid` on every runner.
#[test]
fn a_later_bad_signature_beats_an_earlier_bad_qc_block() {
    let wrong_index = || Change {
        quorum_index: Some(1),
        ..Change::default()
    };
    let _lines = ROTATED_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let control = rotated(wrong_index(), Change::default());
    let (got, _, _, _) = same_as_serial(true, None, &control);
    let (h, valid, states) = last(&got);
    assert!(h == ROTATED && !valid && states.contains("bad-qc-block"), "{:?}", last(&got));
    let bad_sig = Change {
        quorum_sig_from_members: true,
        ..Change::default()
    };
    let edit = rotated(wrong_index(), bad_sig);
    let (got, _, counts, lines) = same_as_serial(true, None, &edit);
    let (h, valid, states) = last(&got);
    assert!(h == ROTATED && !valid && states.contains("bad-qc-invalid"), "{:?}", last(&got));
    assert!(!states.contains("bad-qc-block"), "{states}");
    assert!(counts.iter().all(|&c| c == (227, 2, 2 + 4)), "{counts:?}");
    let qcs = rotated_commitments();
    let quorum = core_line(&qcs[1], CommitmentReject::QuorumSignature);
    assert_rotated_lines(&lines, std::slice::from_ref(&quorum), &quorum);
}

/// (c) Two commitments failing differently, the first's members aggregate and the second's
/// quorum signature: `bad-qc-invalid` on every runner, with step 4 as the node runs it.
#[test]
fn two_failing_commitments_are_bad_qc_invalid() {
    let members = Change {
        members_sig_from_quorum: true,
        ..Change::default()
    };
    let quorum = Change {
        quorum_sig_from_members: true,
        ..Change::default()
    };
    let _lines = ROTATED_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let edit = rotated(members, quorum);
    let (got, _, counts, lines) = same_as_serial(false, None, &edit);
    let (h, valid, states) = last(&got);
    assert!(h == ROTATED && !valid && states.contains("bad-qc-invalid"), "{:?}", last(&got));
    assert!(counts.iter().all(|&c| c == (227, 2, 2 + 4)), "{counts:?}");
    // Core's order at -parbls=1 runs the 4 checks as 2, 3, 1, 0: the second commitment's quorum
    // signature fails first, where push order would reach the first's members aggregate.
    let qcs = rotated_commitments();
    let members = core_line(&qcs[0], CommitmentReject::MembersSignature);
    let quorum = core_line(&qcs[1], CommitmentReject::QuorumSignature);
    assert_rotated_lines(&lines, &[members, quorum.clone()], &quorum);
}

/// (d) An unknown base after a failing commitment is Core's reasonless `return false` before
/// `Wait`, whose control still drains the checks queued so far; rdashd returns before calling the
/// runner, so there is no call at that block. It maps the refusal to a fault that stops V (D5's
/// `qc_failure`), the same report on every runner.
#[test]
fn an_unknown_base_after_a_failing_commitment_stops_v_alike() {
    let _lines = ROTATED_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let bad_sig = Change {
        quorum_sig_from_members: true,
        ..Change::default()
    };
    let unknown = Change {
        quorum_hash: Some(QuorumHash::from([7; 32])),
        ..Change::default()
    };
    let edit = rotated(bad_sig, unknown);
    let (got, reports, counts, _) = same_as_serial(true, Some(ROTATED), &edit);
    assert_eq!(last(&got).0, ROTATED);
    let reported = format!("{reports:?}");
    assert!(reported.contains("quorum block processor"), "{reported}");
    assert!(!reported.contains("bad-qc"), "{reported}");
    assert!(counts.iter().all(|&c| c == (226, 1, 2)), "no call at {ROTATED}: {counts:?}");
}

/// LQ2 D26 T4: at queue(0), case (c)'s [`ROTATED`] logs on V's thread Core's lines in Core's
/// order: `CheckLLMQCommitment`'s per type-6 transaction (the dump, then for a non-null
/// commitment `Verify`'s dump, `VALID QUORUM` and `VALID`), the count line, the
/// `VerifySignatureAsync` dump per non-null commitment, BL-843's check line, then
/// `ConnectBlock(DASH)`; no `ProcessCommitment` line, as `ProcessBlock` returns at the queue.
#[test]
fn the_path_lines_come_in_cores_order() {
    let _lines = ROTATED_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let edit = rotated(
        Change {
            members_sig_from_quorum: true,
            ..Change::default()
        },
        Change {
            quorum_sig_from_members: true,
            ..Change::default()
        },
    );
    let runner = Arc::new(BlsCheckQueue::new(0).expect("the queue"));
    let ran = run(runner, false, None, &edit);
    let (h, valid, _) = last(&ran.outcomes);
    assert!(h == ROTATED && !valid, "{:?}", ran.outcomes);
    let qcs: Vec<_> = commitments(&ran.rotated).into_iter().map(|(i, _)| i).collect();
    let mut want: Vec<String> = Vec::new();
    for (i, tx) in ran.rotated.txs().iter().enumerate() {
        if tx.tx_type() != TxType::QuorumCommitment {
            continue;
        }
        want.push("CFinalCommitment -- CheckLLMQCommitment llmqType[".into());
        if qcs.contains(&i) {
            want.push("CFinalCommitment::Verify mns[".into());
            want.push("CFinalCommitment -- q[".into());
            want.push(format!("CFinalCommitment -- h[{}] CheckLLMQCommitment VALID", ROTATED - 1));
        }
    }
    want.push(format!("[ProcessBlock] h[{ROTATED}] numCommitmentsRequired[2] "));
    for _ in &qcs {
        want.push("CFinalCommitment::VerifySignatureAsync members[".into());
    }
    let quorum = core_line(&rotated_commitments()[1], CommitmentReject::QuorumSignature);
    want.push(quorum);
    want.push("ConnectBlock(DASH): ProcessSpecialTxsInBlock for block ".into());
    assert_eq!(ran.path.len(), want.len(), "{:#?}", ran.path);
    for (line, prefix) in ran.path.iter().zip(&want) {
        assert!(line.starts_with(prefix.as_str()), "{line} is not {prefix}: {:#?}", ran.path);
    }
    assert!(ran.path.iter().all(|l| !l.starts_with("ProcessCommitment -- ")));
}

/// `qc`'s encoding with its quorum public key replaced by the same key's bytes under the other
/// BLS scheme, when those bytes are a valid key under that scheme and not under the version's;
/// `None` otherwise. Only those 48 bytes change.
pub(super) fn other_scheme_key_bytes(qc: &P2pCommitment) -> Option<Vec<u8>> {
    let scheme = commitment_bls_scheme(qc.version());
    let own = qc.bls().quorum_public_key.to_bytes(scheme);
    let other = qc.bls().quorum_public_key.to_bytes(scheme.opposite());
    let key = BlsPkBytes::from_bytes(other);
    let valid = |legacy: bool| {
        if legacy {
            key.is_canonical::<BlsScChia>() && key.to::<BlsScChia>().is_ok()
        } else {
            key.is_canonical::<BlsScIetf>() && key.to::<BlsScIetf>().is_ok()
        }
    };
    if valid(scheme.is_legacy()) || !valid(scheme.opposite().is_legacy()) {
        return None;
    }
    let mut bytes = Vec::new();
    write_commitment(qc, &mut bytes);
    let at: Vec<usize> =
        bytes.windows(own.len()).enumerate().filter(|(_, w)| *w == own).map(|(i, _)| i).collect();
    let [at] = at[..] else {
        panic!("the key occurs once in the commitment: {at:?}");
    };
    bytes[at..at + own.len()].copy_from_slice(&other);
    Some(bytes)
}

/// The first commitment of the mining blocks, in height then wire order, whose key
/// [`other_scheme_key_bytes`] replaces: its height, transaction index, quorum hash and bytes.
fn first_other_scheme_key() -> (u32, usize, QuorumHash, Vec<u8>) {
    let p = qc_chain_params();
    let blocks = linked(&Mined::genesis(&p), decode(QC_CHAIN));
    MINING
        .iter()
        .flat_map(|&h| commitments(&blocks[h as usize - 1].block).into_iter().map(move |c| (h, c)))
        .find_map(|(h, (i, qc))| other_scheme_key_bytes(&qc).map(|b| (h, i, qc.quorum_hash(), b)))
        .expect("a mining block's commitment qualifies")
}

/// Q-4b-0 (DEC-1949 block row): a mining block whose commitment's quorum public key is replaced
/// by its bytes under the other BLS scheme ([`other_scheme_key_bytes`]), re-mined with nothing
/// else changed, is refused at that height with the state below on every runner, and its quorum
/// is not mined.
#[test]
fn a_block_whose_commitment_key_is_in_the_other_scheme() {
    let _lines = ROTATED_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (height, index, quorum_hash, bytes) = first_other_scheme_key();
    assert_eq!((height, index), (ROTATED, 2), "the first commitment that qualifies");
    let edit = |m: &Mined| {
        if m.height != height {
            return None;
        }
        let mut payload = Vec::new();
        payload.extend(1u16.to_le_bytes());
        payload.extend(m.height.to_le_bytes());
        payload.extend_from_slice(&bytes);
        let mut txs = m.block.txs().to_vec();
        txs[index] = super::payloads::special(TRANSACTION_QUORUM_COMMITMENT, payload);
        Some(txs)
    };
    let (got, _, _, _) = same_as_serial(false, None, &edit);
    assert_eq!(
        last(&got),
        (
            ROTATED,
            false,
            "Invalid(ValidationError { result: Consensus, reason: \"bad-qc-invalid\", debug: \"Special \
             Transaction check failed (tx hash \
             bd5e6d78c0e9e7fa848bc7b569ac41056385b6467a689a7b08c7b0edfb9594c5) \" })"
        )
    );
    let ran = run(Arc::new(SerialBlsChecks), false, None, &edit);
    let mined = ran.mined.iter().any(|k| k.windows(32).any(|w| w == quorum_hash.as_bytes()));
    assert!(!mined, "the mutated quorum is not mined");
}
