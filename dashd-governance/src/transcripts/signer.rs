//! The signer's recordings (`test-vectors/gs1`, dashd v24.0.6, format in its `PROVENANCE.md`)
//! replayed against the manager, [`GovSigner`] and an operator from the recording's label, on the
//! serial executor and the fake chain, with the DMN-tip list built from the recorded blocks.
//!
//! Per checkpoint segment (the records between two `check gobject` lines), the objects and votes
//! the signer relays must be the recording's `expect-govobj`/`expect-govobjvote` bytes, as a
//! multiset; at each `check gobject`, the manager's objects and current votes must be the
//! checkpoint's; per tip, in order, the signer's decision lines must be dashd's, assigned by the
//! log-alignment rule.
//!
//! What the replay supplies, as dashd's environment did:
//!
//! - the chain: the frozen bootstrap, `G.setup.json.gz`, then each `submitblock`; `invalidateblock`
//!   goes back to the block's parent. Each tip runs the masternode's identity, the signer (outside
//!   IBD) and then governance's `tip`, as `ActiveContext` is registered before governance;
//! - the active masternode: READY while the list holds a valid masternode whose operator key
//!   verifies the label key's signature, with its proTxHash and collateral; reset otherwise;
//! - `time`, `mocktime` and `timeoffset` set the clock, `mnsync` the sync state, and `restart`
//!   writes the manager's state to `governance.dat`'s bytes and loads them into a fresh handle and
//!   signer, at the same tip.
//!
//! Network records other than delivered objects and votes, and the scheduler, do not reach the
//! signer: the network layer is replayed by [`super`]'s rig, and G9's `govsync` frames are not
//! produced here.
// Core: governance/signing.cpp:325-338; active/context.cpp:90-112

use std::io::Read as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use dash_dml::MnList;
use dash_dml::testkit::replay::payee_rules;
use dash_governance::manager::{GovClock, Manager};
use dash_governance::strings::hash_hex;
use dash_governance::{GovParams, object, vote};
use dash_primitives::{BlockHash, GovVote, TxHash, VoteOutcome, VoteSignal};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::genesis_block;
use dashd_p2p::sim::transcript::unhex;
use serde_json::Value;

use super::{Dml, block, bootstrap, chain_params, current_votes, gobject_list, hex};
use crate::exec::GovEnv;
use crate::exec::fakes::{FakeChain, NoNotify, RecordingSink, SerialExec};
use crate::handle::GovernanceHandle;
use crate::operator::GovOperator;
use crate::operator::label::{self, LabelOperator};
use crate::signer::GovSigner;
use crate::store;
use crate::test_support::FakeIndex;
use crate::tests::logged;
use dash_consensus::primitives::header_bytes;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../test-vectors/gs1");

/// The signer's decision lines (`PROVENANCE.md`, Replay contract).
const DECISIONS: [&str; 4] = [
    "CreateSuperblockCandidate",
    "CreateGovernanceTrigger --",
    "VoteGovernanceTriggers --",
    "VoteFundingTrigger --",
];

const TIP_LINE: &str = "CGovernanceManager::UpdatedBlockTip -- nCachedBlockHeight: ";

type Exec = Arc<SerialExec>;
type Handle = GovernanceHandle<Exec>;

fn is_decision(line: &str) -> bool {
    DECISIONS.iter().any(|p| line.starts_with(p))
}

/// `CreateSuperblockCandidate`'s per-proposal window line, which the pure plan does not log.
fn is_window_line(line: &str) -> bool {
    line.starts_with("CreateSuperblockCandidate -- ") && line.contains(" windowEnd:")
}

fn setup_blocks() -> Vec<Vec<u8>> {
    let path = PathBuf::from(DIR).join("G.setup.json.gz");
    let gz = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut text = String::new();
    flate2::read::GzDecoder::new(&gz[..]).read_to_string(&mut text).expect("gzip");
    let json: Value = serde_json::from_str(&text).expect("JSON");
    json["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|b| unhex(b.as_str().expect("hex")))
        .collect()
}

/// A tip's decision lines: the signer's height and what it logged.
type Tip = (i32, Vec<String>);

/// A segment's signer messages: `govobj` or `govobjvote`, and the payload's hex.
type Msgs = Vec<(&'static str, String)>;

/// What the recording expects: each segment's signer messages and the decision lines per tip.
struct Expected {
    segments: Vec<Msgs>,
    tips: Vec<Tip>,
    window_lines: usize,
}

/// The log-alignment rule: the lines after one `nCachedBlockHeight:` line, up to and including
/// the next, belong to the tip that next line reports.
fn expected(text: &str) -> Expected {
    let mut segments = vec![Vec::new()];
    let (mut tips, mut bucket, mut window_lines) = (Vec::new(), Vec::new(), 0);
    for line in text.lines() {
        let f: Vec<&str> = line.splitn(3, ' ').collect();
        match f[0] {
            "check" if f[1] == "gobject" => segments.push(Vec::new()),
            "expect-govobj" | "expect-govobjvote" => {
                let kind = if f[0] == "expect-govobj" {
                    "govobj"
                } else {
                    "govobjvote"
                };
                segments.last_mut().expect("a segment").push((kind, f[2].to_owned()));
            }
            "log" => {
                let raw: String = serde_json::from_str(&line[4..]).expect("a log string");
                let Some((_, msg)) = raw.split_once("] ") else {
                    continue;
                };
                if let Some(h) = msg.strip_prefix(TIP_LINE) {
                    tips.push((h.parse().expect("a height"), std::mem::take(&mut bucket)));
                } else if is_window_line(msg) {
                    window_lines += 1;
                } else if is_decision(msg) {
                    bucket.push(msg.to_owned());
                }
            }
            _ => {}
        }
    }
    assert!(bucket.is_empty(), "decision lines after the last tip: {bucket:?}");
    Expected {
        segments,
        tips,
        window_lines,
    }
}

/// A segment's messages as a multiset: sorted, repeats kept.
fn multiset(msgs: &Msgs) -> Vec<&(&'static str, String)> {
    let mut v: Vec<_> = msgs.iter().collect();
    v.sort();
    v
}

fn heights(tips: &[Tip]) -> Vec<i32> {
    tips.iter().map(|(h, _)| *h).collect()
}

/// `mnsync`'s asset and the clock the env reads.
struct Env {
    now: i64,
    offset: i64,
    /// `next`s since the last reset: 2 is FINISHED.
    asset: u8,
}

struct SetEnv(Mutex<Env>);

impl SetEnv {
    fn with(&self, f: impl FnOnce(&mut Env)) {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

impl GovEnv for SetEnv {
    fn clock(&self) -> GovClock {
        let e = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        GovClock::new(e.now, e.now + e.offset)
    }

    fn synced(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).asset >= 2
    }

    fn blockchain_synced(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).asset >= 1
    }
}

struct Replay {
    name: &'static str,
    p: Arc<dash_params::ChainSetup>,
    params: GovParams,
    dml: Dml,
    /// The list and the hash of each block, by height.
    lists: Vec<(Arc<MnList>, BlockHash)>,
    exec: Exec,
    env: Arc<SetEnv>,
    sink: Arc<RecordingSink>,
    index: Arc<FakeIndex>,
    handle: Arc<Handle>,
    operator: Option<(Arc<LabelOperator>, String)>,
    signer: Option<GovSigner<Exec>>,
    ibd: bool,
    /// The signer's messages in the current segment.
    sent: Vec<Msgs>,
    tips: Vec<Tip>,
}

fn handle(
    exec: &Exec,
    env: &Arc<SetEnv>,
    sink: &Arc<RecordingSink>,
    index: &Arc<FakeIndex>,
    params: &GovParams,
) -> Arc<Handle> {
    GovernanceHandle::new(
        Manager::new(),
        Arc::clone(exec),
        env.clone(),
        sink.clone(),
        index.clone(),
        Arc::new(NoNotify),
        params.clone(),
    )
}

impl Replay {
    fn new(name: &'static str) -> Self {
        let p = chain_params();
        let params = GovParams::from_chain_params(&p).expect("its parameters");
        let genesis = genesis_block(&p);
        let dml = Dml::new(Arc::clone(&p), header_bytes(genesis.header().raw()));
        let lists = vec![(Arc::clone(&dml.list), genesis.hash())];
        let exec = Arc::new(SerialExec::new(FakeChain::new(0, MnList::default_pre_dip3())));
        let env = Arc::new(SetEnv(Mutex::new(Env {
            now: 0,
            offset: 0,
            asset: 0,
        })));
        let sink = Arc::new(RecordingSink::default());
        let index = Arc::new(FakeIndex::default());
        let gov = handle(&exec, &env, &sink, &index, &params);
        gov.set_loaded(true);
        let mut r = Self {
            name,
            p,
            params,
            dml,
            lists,
            exec,
            env,
            sink,
            index,
            handle: gov,
            operator: None,
            signer: None,
            ibd: false,
            sent: vec![Vec::new()],
            tips: Vec::new(),
        };
        for raw in bootstrap().blocks.iter().chain(&setup_blocks()) {
            r.connect(raw, false);
        }
        r
    }

    fn height(&self) -> i32 {
        i32::try_from(self.dml.headers.len() - 1).expect("a height")
    }

    /// The chain at the list's tip: its height, list, active blocks and first projected payee.
    fn set_chain(&self) {
        let (h, list) = (self.height(), Arc::clone(&self.dml.list));
        let mut chain = self.exec.chain();
        chain.tip = u32::try_from(h).expect("a height");
        chain.payee = Ok(list
            .projected_payees(payee_rules(&self.p, h), 1)
            .first()
            .map(|dmn| *dmn.pro_tx_hash.as_bytes()));
        chain.list = list;
    }

    fn connect(&mut self, raw: &[u8], signal: bool) {
        let b = block(raw);
        self.dml.connect(&b);
        self.lists.push((Arc::clone(&self.dml.list), b.hash()));
        let h = self.height();
        for tx in b.txs() {
            self.index.put(tx, b.hash());
        }
        self.exec.chain().active.insert(b.hash(), u32::try_from(h).expect("a height"));
        self.set_chain();
        if self.changes(h) {
            self.handle.mn_list_changed(&self.dml.list);
        }
        if signal {
            self.tip();
        } else {
            self.handle.tip(h).wait().expect("the tip command ran");
        }
    }

    /// `InvalidateBlock(hash)`: the blocks from the tip down to `hash` undone, then the tip, the
    /// block's parent, signalled once.
    fn invalidate(&mut self, hash: &str) {
        let at = (1..self.lists.len())
            .find(|&i| hash_hex(self.lists[i].1.as_bytes()) == hash)
            .unwrap_or_else(|| panic!("{}: block {hash} not active", self.name));
        while self.lists.len() > at {
            let h = self.height();
            let changed = self.changes(h);
            self.exec.chain().active.retain(|_, height| i32::try_from(*height) != Ok(h));
            self.dml.headers.pop();
            self.lists.pop();
            self.dml.list = Arc::clone(&self.lists.last().expect("a list").0);
            self.set_chain();
            if changed {
                self.handle.mn_list_changed(&self.dml.list);
            }
        }
        self.tip();
    }

    /// Whether block `h`'s list diff has changes, which `NotifyMasternodeListChanged`'s
    /// `CheckAndRemove` follows inside the connect or the undo.
    // Core: validation.cpp:2413-2417, :2995-2999; dsnotificationinterface.cpp:90-96
    fn changes(&self, h: i32) -> bool {
        let at = usize::try_from(h).expect("a height");
        self.lists[at - 1].0.diff_to(&self.lists[at].0).has_changes()
    }

    /// `CActiveMasternodeManager`'s state at the tip: the valid masternode whose operator key
    /// verifies our signature.
    // Core: active/masternode.cpp:112-173, :175-224
    fn identity(&self, operator: &LabelOperator, pro_tx: &str) {
        let probe = |sig| {
            let (outpoint, parent) = (label::null_outpoint(), TxHash::from_lendian([1; 32]));
            GovVote::new(outpoint, parent, VoteOutcome::new(1), VoteSignal::new(1), 0, sig)
        };
        let sig = operator.sign_basic(&vote::signature_hash(&probe(Vec::new())));
        let signed = probe(sig.expect("a signature"));
        let ours = self
            .dml
            .list
            .iter_valid()
            .find(|dmn| vote::check_operator_signature(&signed, &dmn.cold.pub_key_operator));
        let identity = ours.map(|dmn| {
            assert_eq!(hash_hex(dmn.pro_tx_hash.as_bytes()), pro_tx, "{}", self.name);
            (*dmn.pro_tx_hash.as_bytes(), dmn.collateral)
        });
        operator.set_identity(identity);
    }

    /// One tip: the identity, the signer outside IBD, then governance's `UpdatedBlockTip`.
    fn tip(&mut self) {
        let h = self.height();
        if let Some((operator, pro_tx)) = &self.operator {
            self.identity(operator, pro_tx);
        }
        if let Some(signer) = self.signer.as_ref().filter(|_| !self.ibd) {
            self.sink.take();
            let (ran, lines) = logged(|| signer.updated_block_tip(h));
            ran.expect("the signer's command ran");
            let chain = self.exec.chain();
            assert!(chain.fatal.borrow().is_empty(), "{}: a fatal stop", self.name);
            assert!(chain.asserted.borrow().is_empty(), "{}: a failed assert", self.name);
            let lines = lines.into_iter().map(|(_, l)| l).filter(|l| is_decision(l)).collect();
            self.tips.push((h, lines));
            let m = self.handle.state_for_test();
            let seg = self.sent.last_mut().expect("a segment");
            for effects in self.sink.take() {
                for hash in &effects.relay_objects {
                    let mut b = Vec::new();
                    m.object_for_hash(hash).expect("our object").encode(&mut b);
                    seg.push(("govobj", hex(&b)));
                }
                for hash in &effects.relay_votes {
                    let mut b = Vec::new();
                    m.vote_for_hash(hash).expect("our vote").encode(&mut b);
                    seg.push(("govobjvote", hex(&b)));
                }
            }
        } else {
            self.tips.push((h, Vec::new()));
        }
        self.handle.tip(h).wait().expect("the tip command ran");
    }

    /// The manager's state written to `governance.dat`'s bytes, which keep no cached flags, and
    /// loaded into a fresh handle and signer at the same tip, which startup signals to governance
    /// alone, then to every subscriber once the masternode's identity is known.
    // Core: init.cpp:2484-2496, :2586-2592; active/context.cpp:90-93
    fn restart(&mut self, now: i64) {
        let file =
            store::encode(self.handle.stored_state().expect("a loaded set"), self.p.message_start);
        let state = store::decode(&file, self.p.message_start).expect("its own file").state;
        self.env.with(|e| {
            *e = Env {
                now,
                offset: 0,
                asset: 0,
            }
        });
        self.handle = handle(&self.exec, &self.env, &self.sink, &self.index, &self.params);
        self.handle.load_cache(state, self.height(), &self.dml.list);
        self.signer = self
            .operator
            .as_ref()
            .map(|(op, _)| GovSigner::new(Arc::clone(&self.handle), op.clone()));
        self.handle.tip(self.height()).wait().expect("the tip command ran");
        self.tips.push((self.height(), Vec::new()));
        self.tip();
    }

    /// `check gobject`: `gobject list all` and `gobject getcurrentvotes` against the manager at
    /// the tip's list; then a new segment.
    fn checkpoint(&mut self, json: &str) {
        let json: Value = serde_json::from_str(json).expect("a check's JSON");
        let at = format!("{}: {}", self.name, json["label"].as_str().expect("a label"));
        let m = self.handle.state_for_test();
        let list = &self.dml.list;
        assert_eq!(
            gobject_list(&m, list, &self.params),
            *json["objects"].as_object().expect("objects"),
            "{at}: gobject list all"
        );
        assert_eq!(
            current_votes(&m, list),
            *json["votes"].as_object().expect("votes"),
            "{at}: gobject getcurrentvotes"
        );
        drop(m);
        self.sent.push(Vec::new());
    }

    fn input(&mut self, line: &str) {
        if let Some(json) = line.strip_prefix("check gobject ") {
            self.checkpoint(json);
            return;
        }
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "operator" => {
                let op = Arc::new(LabelOperator::new(f[1]));
                self.signer = Some(GovSigner::new(Arc::clone(&self.handle), op.clone()));
                self.operator = Some((op, f[2].to_owned()));
            }
            "mocktime" | "time" => {
                let now = f[1].parse().expect("a time");
                self.env.with(|e| e.now = now);
            }
            "timeoffset" => {
                let offset = f[1].parse().expect("seconds");
                self.env.with(|e| e.offset = offset);
            }
            "mnsync" => match f[1] {
                "next" => self.env.with(|e| e.asset += 1),
                "reset" => self.env.with(|e| e.asset = 0),
                other => panic!("mnsync {other}"),
            },
            "ibd" => self.ibd = f[1] == "1",
            "submitblock" => self.connect(&unhex(f[1]), true),
            "invalidateblock" => self.invalidate(f[1]),
            "restart" => self.restart(f[1].parse().expect("a time")),
            ">" if f[2] == "govobj" => {
                let obj = object::decode_network(&mut &unhex(f[3])[..]).expect("an object");
                self.handle.admit(obj).wait().expect("the admission ran");
            }
            ">" if f[2] == "govobjvote" => {
                let v = vote::decode_network(&unhex(f[3])).expect("a vote");
                let list = Arc::clone(&self.dml.list);
                self.handle.process_vote(&v, &list);
            }
            _ => {}
        }
    }
}

/// Replays `G<name>.txt` and compares; returns the window lines the plan does not log.
fn run(name: &'static str) -> usize {
    let path = PathBuf::from(DIR).join(format!("{name}.txt"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let want = expected(&text);
    let mut r = Replay::new(name);
    for line in text.lines() {
        r.input(line);
    }
    assert_eq!(r.sent.len(), want.segments.len(), "{name}: segments");
    for (i, (got, want)) in r.sent.iter().zip(&want.segments).enumerate() {
        assert_eq!(multiset(got), multiset(want), "{name}: segment {i}'s signer messages");
    }
    assert_eq!(heights(&r.tips), heights(&want.tips), "{name}: the tips");
    for (i, (got, exp)) in r.tips.iter().zip(&want.tips).enumerate() {
        assert_eq!(got, exp, "{name}: decision lines at tip #{i}");
    }
    want.window_lines
}

#[test]
fn g1_create() {
    assert_eq!(run("G1"), 0);
}

#[test]
fn g2_dedup() {
    assert_eq!(run("G2"), 0);
}

#[test]
fn g3_not_payee() {
    assert_eq!(run("G3"), 0);
}

#[test]
fn g4_competing() {
    assert_eq!(run("G4"), 0);
}

/// The window line names the proposal one second outside.
#[test]
fn g5_budget_window() {
    assert_eq!(run("G5"), 1);
}

#[test]
fn g6_gates() {
    assert_eq!(run("G6"), 0);
}

#[test]
fn g7_restart() {
    assert_eq!(run("G7"), 0);
}

#[test]
fn g8_prior_no() {
    assert_eq!(run("G8"), 0);
}

#[test]
fn g9_clocks() {
    assert_eq!(run("G9"), 1);
}

#[test]
fn g10_key_change() {
    assert_eq!(run("G10"), 0);
}

#[test]
fn g11_reorg() {
    assert_eq!(run("G11"), 0);
}
