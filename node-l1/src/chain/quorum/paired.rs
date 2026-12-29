//! O2b-5q phase 2 [OPUS-ONLY]: Core's QFCOMMIT op, POST `llmq_due`, `mineable` and `llmq_s` and
//! TEMPLATE's commitments against the node's QFCOMMIT interim, on S3's recorded cut: each step
//! run on both sides and judged equal, QFCOMMIT's reply whole where the node's verdict names
//! Core's class ([`QFCOMMIT_NAMED_CLASSES`]), and `fx` name by name (compare.rs).

use std::collections::{BTreeMap, HashMap};

use dash_consensus::primitives::decode_block;
use dash_dml::specialtx::sig::inputs_hash;
use dash_oracle_sys::{BlockAt, ChainOp, LlmqDue, Pin, Post, RestartKind};
use dash_params::LlmqType;
use dash_primitives::{InputsHash, MnType, ProUpServTx, SpecialPayload};
use dash_statedigest::{Hash256, Kind, Record, Value as SdValue};
use dash_testkit::keys::derive_basic_bls_key;
use dash_types::Signable;
use dash_types::codec::BaseCodec;
use serde_json::Value;

use super::*;
use crate::chain::build::{BlockPlan, Built, Input, MATURITY, OP_1, TxPlan};
use crate::chain::compare::Skipped;
use crate::chain::core::{CoreSut, Schedule};
use crate::chain::diff::{Judgement, judge};
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::node::{NodeSide, NodeStep, QFCOMMIT_NAMED_CLASSES};
use crate::chain::step::Step;

/// Extends before a window must have opened: two DKG intervals.
const MAX_EXTENDS: usize = 48;

/// Core's session and the node on S3's cut, both restored at its input clock.
pub(crate) struct Pair {
    pub(crate) core: CoreSut,
    pub(crate) node: NodeSide,
    pub(crate) img: EvoImage,
    /// The model: the cut, then each block the pair submitted, its commitments absorbed into the
    /// world's quorum table.
    pub(crate) world: World,
    /// Core's post after the last step.
    pub(crate) post: Post,
    /// Core's step of the last block an Extend submitted.
    extended: Option<Step>,
    /// The run's quorum rows ([`rows::Rows`]), fed every step, and what they credited.
    rows: rows::Rows,
    credited: BTreeMap<&'static str, usize>,
    _dir: tempfile::TempDir,
}

impl Pair {
    fn open() -> Option<Pair> {
        Self::open_on(Schedule::S3)
    }

    pub(crate) fn open_on(schedule: Schedule) -> Option<Pair> {
        let img = match load_cut(schedule.name()) {
            Ok(img) => img,
            Err(LoadError::MissingDefault(_)) => return None,
            Err(e) => panic!("image: {e}"),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, _) = NodeSide::start(Pin::V24_0, schedule, dir.path()).expect("node");
        let (mut core, _) = CoreSut::start(Pin::V24_0, schedule).expect("core");
        let n = node.restore(img.input_clock()).expect("node restore");
        let c = core.restore(img.input_clock()).expect("core restore");
        let open = judge(&c.step, &n, &[]);
        assert!(matches!(open, Judgement::Same(_)), "restore: {open:?}");
        let world = img.world(schedule);
        let mut rows = rows::Rows::default();
        rows.see_op(&ChainOp::SetTime(img.input_clock()), &c.step, false, &mut Vec::new());
        Some(Pair {
            core,
            node,
            img,
            world,
            post: c.step.post,
            extended: None,
            rows,
            credited: BTreeMap::new(),
            _dir: dir,
        })
    }

    /// `op` on both sides: Core's step and the node's.
    pub(crate) fn both(&mut self, op: &ChainOp) -> (Step, NodeStep) {
        let c = self.core.step(op).expect("Core's step");
        let n = self.node.step(op).expect("served");
        assert!(!c.tainted, "a tie decided Core's step");
        self.post = c.step.post.clone();
        let null = |r: &Result<Value, _>| matches!(r, Ok(Value::Null));
        let kept = matches!(op, ChainOp::Block(_))
            && null(&c.step.reply.outcome)
            && null(&n.step.reply.outcome);
        let mut rows = Vec::new();
        self.rows.see_op(op, &c.step, kept, &mut rows);
        for row in rows {
            *self.credited.entry(row).or_default() += 1;
        }
        (c.step, n)
    }

    /// How often the feed credited `row`.
    fn credited(&self, row: &str) -> usize {
        self.credited.get(row).copied().unwrap_or(0)
    }

    /// `op` on both sides, judged the same.
    pub(crate) fn same(&mut self, op: &ChainOp) -> Step {
        self.judged(op).0
    }

    /// `op` on both sides, judged the same: Core's step and what the judgement skipped.
    pub(crate) fn judged(&mut self, op: &ChainOp) -> (Step, Skipped) {
        let (c, n) = self.both(op);
        let j = judge(&c, &n, &[]);
        let Judgement::Same(skipped) = j else {
            panic!("{} at {:?}: {j:?}", crate::chain::run::op_kind(op), c.post.tip);
        };
        (c, skipped)
    }

    pub(crate) fn tip(&self) -> BlockAt {
        self.post.tip.expect("a live post")
    }

    fn due(&self) -> Vec<LlmqDue> {
        self.post.llmq_due.clone().expect("a live post")
    }

    /// Core's TEMPLATE, ground and submitted to both sides: its reply's `commitments`.
    pub(crate) fn extend(&mut self) -> Vec<Value> {
        self.extend_with(|_| ()).0
    }

    /// Core's TEMPLATE, `edit`ed, ground and submitted to both sides, which both accept it: its
    /// reply's `commitments` and what `edit` returned. The node makes its template too: Core's
    /// TEMPLATE ran the proposal path on its block (at a cycle base it writes that block's
    /// snapshot row, DESIGN-O2b-5 §1.3), so the node's must, on the same block.
    pub(crate) fn extend_with<R>(
        &mut self,
        edit: impl FnOnce(&mut BlockPlan) -> R,
    ) -> (Vec<Value>, R) {
        let (t, skipped) = self.judged(&ChainOp::Template);
        assert_eq!(skipped.template_commitments, 1, "a template's commitments, counted");
        let reply = t.reply.outcome.expect("a template");
        let mut plan = BlockPlan::from_block(&template_block(&reply)).expect("Core's template");
        let r = edit(&mut plan);
        let built = plan.build();
        let c = self.same(&ChainOp::Block(built.bytes.clone()));
        assert_eq!(c.reply.outcome, Ok(Value::Null), "the block is accepted");
        self.extended = Some(c);
        self.accepted(built);
        (reply["commitments"].as_array().expect("TEMPLATE's commitments").clone(), r)
    }

    /// Extends until the next block has a due quorum of `t` with members: that quorum.
    fn extend_to_due(&mut self, t: LlmqType) -> Due {
        for _ in 0..MAX_EXTENDS {
            let due = dues(&self.due(), &self.model_slots()).expect("llmq_due is the model's");
            if let Some(d) = due.into_iter().find(|d| d.llmq_type == t && !d.members.is_empty()) {
                return d;
            }
            self.extend();
        }
        panic!("no due {t:?} quorum within {MAX_EXTENDS} blocks");
    }

    /// A block both sides connected: the model's new tip, its commitments absorbed.
    fn accepted(&mut self, built: Built) {
        let core_tip = self.tip().1.0;
        let w = &mut self.world;
        let parent = w.tip;
        let height = w.blocks[parent].height + 1;
        let time = u32::from_le_bytes(built.header[68..72].try_into().expect("4 bytes"));
        let bytes = built.bytes.clone();
        let id = w.add(crate::chain::world::Block {
            hash: built.hash,
            parent: Some(parent),
            height,
            time,
            built: Some(built),
            creates: Vec::new(),
            spends: Vec::new(),
            held: crate::chain::world::Held::Data,
            invalid: false,
            mutation: None,
            seq: crate::chain::world::Seq::Arrived,
            durable: None,
        });
        w.tip = id;
        crate::chain::generate::absorb(w, id, height, &bytes);
        assert_eq!(w.blocks[id].hash, core_tip, "the model's tip is Core's");
    }

    /// The model's due slots for the block after Core's tip.
    fn model_slots(&self) -> Vec<Slot> {
        let tip = self.world.tip;
        self.world.quorums.due_slots(&self.world, tip, self.world.blocks[tip].height + 1)
    }

    /// QFCOMMIT on both sides: Core's class and its reply without it. The node's reply is Core's,
    /// class included where the node's verdict names it ([`QFCOMMIT_NAMED_CLASSES`], L3's ruling
    /// Q3), and every other plane (post `mineable` included) is judged the same.
    fn qfcommit(&mut self, qc: &[u8]) -> (String, Value) {
        let op = ChainOp::QfCommit(qc.to_vec());
        let (mut c, n) = self.both(&op);
        let mut reply = c.reply.outcome.clone().expect("Core's QFCOMMIT reply");
        let class = reply["class"].as_str().expect("a class").to_owned();
        let mut bare = reply.clone();
        bare.as_object_mut().expect("an object").remove("class");
        if !QFCOMMIT_NAMED_CLASSES.contains(&class.as_str()) {
            reply = bare.clone();
        }
        assert_eq!(n.step.reply.outcome, Ok(reply.clone()), "{class}: the node's reply");
        c.reply.outcome = Ok(reply);
        let j = judge(&c, &n, &[]);
        assert!(matches!(j, Judgement::Same(_)), "{class}: {j:?}");
        (class, bare)
    }
}

#[test]
fn s3_templates_pair_over_twenty_extends() {
    let Some(mut pair) = Pair::open() else {
        return;
    };
    let start = pair.tip().0;
    for _ in 0..20 {
        pair.extend();
    }
    assert_eq!(pair.tip().0, start + 20);

    // The miner selects at least MTP + 1. Moving mocktime back exposes the future-time check.
    pair.same(&ChainOp::SetTime(pair.img.input_clock() - 256 * 120));
    let (t, skipped) = pair.judged(&ChainOp::Template);
    let error = t.reply.outcome.expect_err("future template");
    assert_eq!(error.code, Some(-1));
    assert!(error.message.contains("time-too-new"), "{}", error.message);
    assert_eq!(skipped.template_commitments, 0, "an error reply has no commitments");
}

#[test]
fn evo_posts_pair_at_open_and_after_twenty_extends() {
    for schedule in [Schedule::S3, Schedule::S3is] {
        let Some(mut pair) = Pair::open_on(schedule) else {
            return;
        };
        let check = |p: &Post| {
            assert!(p.mnl.flatten().is_some());
            assert_eq!(p.mn_meta.as_deref(), Some([].as_slice()));
            assert!(p.credit_pool.as_ref().is_some_and(|pool| pool.balance > 0));
            // S3's manifest: v24's MNHF signal, bit 13 mined at 650.
            assert_eq!(p.ehf.as_deref(), Some([(13, 650)].as_slice()));
        };
        check(&pair.post);
        for _ in 0..20 {
            pair.extend();
        }
        check(&pair.post);
    }
}

#[test]
fn level_four_restart_pairs_verifydb_stream() {
    for kind in [RestartKind::Clean, RestartKind::Kill] {
        let Some(mut pair) = Pair::open() else {
            return;
        };
        let step = pair.same(&ChainOp::Restart(kind));
        for kind in [Kind::Disconnect, Kind::Connect] {
            assert!(step.records.iter().any(|r| matches!(r, Record::Outcome(o)
                if o.id.org == dash_statedigest::Origin::Verifydb && o.kind() == kind)));
        }
    }
}

fn spendable_true_coin(pair: &Pair) -> Option<(Input, i64)> {
    let height = u32::try_from(pair.tip().0 + 1).ok()?;
    pair.node.tip_coins()?.ok()?.into_iter().find_map(|(key, packed)| {
        let coin = packed.as_ref();
        (coin.script_pubkey().as_script() == Some(&[OP_1])
            && (!coin.is_coinbase() || height - coin.height() >= MATURITY))
            .then(|| (Input::new((*key.txid().as_bytes(), key.vout()), Vec::new()), coin.value()))
    })
}

/// A ProUpServTx for a registered regular masternode, and its `ban_reset` entry in the next block.
/// May extend the pair first, to mature a coin for it. No chain op sets a platform ban (oracle.h:2522-2537): Core's reset returns false for
/// the missing meta entry (masternode/meta.cpp:187-195), and both sides still record it.
fn revival(pair: &mut Pair) -> (TxPlan, Vec<SdValue>) {
    let (input, amount) = spendable_true_coin(pair).unwrap_or_else(|| {
        // The templates pay OP_TRUE. Mature one when the image has no such spendable output.
        for _ in 0..MATURITY {
            pair.extend();
        }
        spendable_true_coin(pair).expect("a mature OP_TRUE coinbase output")
    });
    let mut tx = TxPlan::simple(vec![input], vec![(amount, vec![OP_1])]);
    tx.version = 3;
    tx.tx_type = TxType::ProviderUpdateService.to_base();
    let (id, mn, reg) = pair
        .img
        .keys
        .mns
        .iter()
        .find_map(|mn| {
            let record = &pair.img.blocks[usize::try_from(mn.registered_height).ok()? - 1];
            let block = decode_block(&mut record.bytes.as_slice()).ok()?.into_value();
            block.txs().iter().find_map(|tx| {
                let id = tx.txid();
                if *id.as_bytes() != display_hash(&mn.protx)? {
                    return None;
                }
                let decoded = tx.payload()?.ok()?;
                let SpecialPayload::ProviderRegister(reg) = decoded.payload() else {
                    return None;
                };
                (reg.mn_type() == MnType::Regular).then(|| (id, mn, reg.clone()))
            })
        })
        .expect("a registered regular MN");
    let mut payload = ProUpServTx::new(
        reg.version(),
        reg.mn_type(),
        id,
        reg.net_info().clone(),
        Default::default(),
        InputsHash::from_lendian(inputs_hash(&tx.tx())),
        None,
        None,
        None,
    );
    let sig = BlsSigBytes::from(mn.operator_sk.sign_with(&payload.payload(&()), BlsSigId::Basic));
    payload
        .set_signature(sig.as_bytes(), &reg.pub_key_operator(), &())
        .expect("operator signature");
    payload.encode(&mut tx.extra_payload);
    let reset = vec![
        SdValue::hash(&Hash256::from_wire_bytes(*id.as_bytes())),
        SdValue::Int(i64::from(pair.tip().0 + 1)),
        SdValue::Bool(false),
    ];
    (tx, reset)
}

#[test]
fn revive_and_disconnect_pair_the_masternode_effects() {
    let Some(mut pair) = Pair::open() else {
        return;
    };
    let (tx, reset) = revival(&mut pair);
    pair.extend_with(|plan| plan.txs.push(tx));
    let step = pair.extended.as_ref().expect("connected");
    assert_eq!(fx_named(step, Kind::Connect, "ban_reset"), vec![reset]);
    assert_eq!(fx_named(step, Kind::Connect, "mn_changed"), vec![vec![SdValue::Bool(false)]]);
    let undo = pair.same(&ChainOp::Invalidate(pair.tip().1.0));
    assert!(fx_named(&undo, Kind::Disconnect, "ban_reset").is_empty());
    assert_eq!(fx_named(&undo, Kind::Disconnect, "mn_changed"), vec![vec![SdValue::Bool(true)]]);
}

/// M4's platform-ban reset in a block that fails later: ConnectBlock calls the reset with the
/// special transactions (evo/deterministicmns.cpp:737) and only then checks the coinbase's amount
/// (validation.cpp:2874-2877), so the refused block's record carries the call on both sides. A
/// block with the same revival and the right amount then connects, and calls it again. As no ban
/// is set, this pairs the call and its place, not a change in the meta store.
#[test]
fn a_block_refused_after_the_revival_pairs_the_ban_reset() {
    let Some(mut pair) = Pair::open() else {
        return;
    };
    let (tx, reset) = revival(&mut pair);
    let tip = pair.tip();
    let template = pair.same(&ChainOp::Template).reply.outcome.expect("a template");
    let mut plan = BlockPlan::from_block(&template_block(&template)).expect("Core's template");
    plan.txs.push(tx.clone());
    plan.txs[0].outputs[0].0 += 1;
    let refused = pair.same(&ChainOp::Block(plan.build().bytes));
    assert_eq!(refused.reply.outcome, Ok(Value::from("bad-cb-amount")));
    assert_eq!(fx_named(&refused, Kind::Reject, "ban_reset"), vec![reset.clone()]);
    assert!(fx_named(&refused, Kind::Reject, "mn_changed").is_empty());
    assert_eq!(pair.tip(), tip, "the refused block moved the tip");

    pair.extend_with(|plan| plan.txs.push(tx));
    let step = pair.extended.as_ref().expect("connected");
    assert_eq!(fx_named(step, Kind::Connect, "ban_reset"), vec![reset]);
    assert_eq!(fx_named(step, Kind::Connect, "mn_changed"), vec![vec![SdValue::Bool(false)]]);
}

/// The S3 operators' keys, by proTxHash.
fn operator_keys(img: &EvoImage) -> HashMap<Hash, BasicSk> {
    img.keys
        .mns
        .iter()
        .map(|mn| (display_hash(&mn.protx).expect("a proTxHash"), mn.operator_sk.clone()))
        .collect()
}

/// A quorum secret key no recorded quorum uses.
fn test_quorum_sk(seed: u8) -> BasicSk {
    BasicSk::try_from(derive_basic_bls_key(&[seed; 32], 0).sk).expect("a key")
}

/// `due`'s commitment for block `height`, as the builder makes it for `pick`.
fn built(due: &Due, height: u32, pick: Pick<'_>, keys: &HashMap<Hash, BasicSk>) -> Qc {
    let txs = build_commitments(std::slice::from_ref(due), height, &[pick], keys).expect("built");
    read_qc_payload(&txs[0].extra_payload).expect("a commitment payload").1
}

/// Every member valid and signing.
fn full<'k>(due: &Due, sk: &'k BasicSk) -> Real<'k> {
    let size = usize::from(params(due.llmq_type).expect("enabled").size);
    let bits: Vec<bool> = (0..size).map(|i| i < due.members.len()).collect();
    Real {
        valid_members: bits.clone(),
        signers: bits,
        quorum_sk: sk,
        vvec_hash: [7; 32],
    }
}

fn reply(kind: &str, score: Option<i32>, inv: Option<&Qc>) -> Value {
    let inv = inv.map(|qc| {
        let mut h = dash_consensus::hash::sha256d(&qc.to_bytes());
        h.reverse();
        Value::String(crate::chain::shape::hex(h))
    });
    serde_json::json!({"inv": inv, "kind": kind, "score": score})
}

/// QFCOMMIT reaches each class 2–11 on both sides with equal replies (§1.2's table): one
/// commitment per class, built for LLMQ_TEST's due quorum, in the order the classes' preconditions
/// allow (an invalid one before its quorum has a pool entry; mined once a template mined it).
#[test]
fn qfcommit_reaches_each_class_on_both_sides_with_equal_replies() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let sk = test_quorum_sk(1);
    let good = built(&due, height, Pick::Real(full(&due, &sk)), &keys);
    let null = built(&due, height, Pick::Null, &keys);
    let mut classes = Vec::new();
    let mut run = |p: &mut Pair, qc: &Qc, want: Value| {
        let (class, got) = p.qfcommit(&qc.to_bytes());
        assert_eq!(got, want, "{class}");
        classes.push(class);
    };
    run(&mut p, &null, reply("misbehaving", Some(100), None));
    let mut unknown_type = good.clone();
    unknown_type.llmq_type = 0xee;
    run(&mut p, &unknown_type, reply("misbehaving", Some(100), None));
    let mut unknown_block = good.clone();
    unknown_block.quorum_hash = [0xab; 32];
    run(&mut p, &unknown_block, reply("ignored", None, None));
    // A header-only child of the tip: in the index, not in the active chain.
    let t = p.core.step(&ChainOp::Template).expect("TEMPLATE").step;
    let bytes = template_block(&t.reply.outcome.expect("a template"));
    let side = BlockPlan::from_block(&bytes).expect("Core's template").build();
    p.same(&ChainOp::Header(side.header));
    let mut offchain = good.clone();
    offchain.quorum_hash = side.hash;
    run(&mut p, &offchain, reply("ignored", None, None));
    let mut not_first = good.clone();
    not_first.quorum_hash = p.tip().1.0;
    run(&mut p, &not_first, reply("misbehaving", Some(100), None));
    let mut too_old = good.clone();
    let interval = u32::from(params(LlmqType::LlmqTest).expect("enabled").dkg_interval);
    let base = due_base_height(&p.world, &due) - 2 * interval;
    let old = p.world.ancestor(p.world.tip, base).expect("an old cycle base");
    too_old.quorum_hash = p.world.blocks[old].hash;
    run(&mut p, &too_old, reply("misbehaving", Some(100), None));
    let mut invalid = good.clone();
    invalid.members_sig = good.quorum_sig;
    run(&mut p, &invalid, reply("misbehaving", Some(100), None));
    run(&mut p, &good, reply("accepted", None, Some(&good)));
    run(&mut p, &good, reply("ignored", None, None));
    let commitments = p.extend();
    assert!(
        commitments.iter().any(
            |c| c[2] == Value::String(display(&good.quorum_hash)) && c[3] == Value::Bool(false)
        ),
        "the template mined the pool's commitment: {commitments:?}"
    );
    run(&mut p, &good, reply("ignored", None, None));
    assert_eq!(
        classes,
        [
            "null",
            "unknown-type",
            "unknown-block",
            "not-active",
            "not-first-block",
            "too-old",
            "invalid",
            "added",
            "pool-entry",
            "mined"
        ]
    );
    for (_, row) in crate::chain::quorum::ops::QF_CLASS_ROWS {
        assert_eq!(p.credited(&format!("evo.qfcommit.{row}")), 1, "{row}");
    }
}

/// QFCOMMIT, then TEMPLATE mines it: Core's template carries the delivered commitment, the block
/// is accepted by both sides, and both pools erase it (post `mineable` judged each step).
#[test]
fn a_delivered_commitment_is_mined_by_the_next_template_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTestPlatform);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let sk = test_quorum_sk(2);
    let qc = built(&due, height, Pick::Real(full(&due, &sk)), &keys);
    deliver_and_mine(&mut p, &qc);
    dues(&p.due(), &p.model_slots()).expect("the model drops the mined quorum, as Core does");
    for row in ["evo.qc.real_mined", "evo.qc.real_via_qfcommit_template"] {
        assert_eq!(p.credited(row), 1, "{row}");
    }
}

/// The PoSe-punish op (`evo.qc.pose_partial_valid`): an LLMQ_TEST commitment whose one member is
/// not valid, delivered and mined, connects alike on both sides (C `mnl` included, which carries
/// the member's PoSe score).
#[test]
fn a_pose_punished_commitment_is_mined_alike_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let sk = test_quorum_sk(4);
    let pick = pose_punish(&due, 0, &sk, [8; 32]).expect("LLMQ_TEST");
    let qc = built(&due, height, Pick::Real(pick), &keys);
    assert!(!qc.valid_members[0] && qc.valid_members[1..due.members.len()].iter().all(|b| *b));
    deliver_and_mine(&mut p, &qc);
    assert_eq!(p.credited("evo.qc.pose_partial_valid"), 1);
}

/// QFCOMMIT `qc`, then TEMPLATE mines it: Core's template carries it, the block is accepted by
/// both sides, and both pools erase it (post `mineable` judged each step).
fn deliver_and_mine(p: &mut Pair, qc: &Qc) {
    let (class, _) = p.qfcommit(&qc.to_bytes());
    assert_eq!(class, "added");
    mine_pooled(p, qc);
}

/// Core's TEMPLATE mines `qc`, the one commitment in the pool, and the pool is empty after.
fn mine_pooled(p: &mut Pair, qc: &Qc) {
    let pool = p.post.mineable.clone().expect("a live post");
    assert_eq!(pool.commitments.len(), 1, "the pool holds it: {pool:?}");
    let commitments = p.extend();
    let hash = {
        let mut h = dash_consensus::hash::sha256d(&qc.to_bytes());
        h.reverse();
        crate::chain::shape::hex(h)
    };
    assert!(
        commitments.iter().any(|c| c[4] == Value::String(hash.clone())),
        "TEMPLATE mined {hash}: {commitments:?}"
    );
    let pool = p.post.mineable.clone().expect("a live post");
    assert!(pool.commitments.is_empty() && pool.by_quorum.is_empty(), "erased: {pool:?}");
}

/// A built non-null commitment is accepted by both sides: put in the node's pool unchecked, the
/// node's template mines it (its CbTx commits to it), and the block is accepted by Core and the
/// node alike.
#[test]
fn a_built_non_null_commitment_is_accepted_by_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let sk = test_quorum_sk(3);
    let qc = built(&due, height, Pick::Real(full(&due, &sk)), &keys);
    p.node.add_mineable(&qc.to_bytes()).expect("decodes").expect("V serves");
    let tmpl = p.node.create_template(&[OP_1]).expect("the node's template");
    p.node.discard_records();
    let bytes = dash_consensus::core_serialize(&tmpl.block);
    let block = BlockPlan::from_block(&bytes).expect("the node's template").build();
    assert!(
        block.bytes.windows(48).any(|w| w == qc.public_key),
        "the template carries the built commitment"
    );
    let c = p.same(&ChainOp::Block(block.bytes.clone()));
    assert_eq!(c.reply.outcome, Ok(Value::Null), "both accept it");
    p.accepted(block);
    assert_eq!(p.credited("evo.qc.real_mined"), 1);
}

/// The interim's lock is a leaf (§3.4 (b)): entered under an evo layer lock, it asserts before it
/// takes the mineable pool's lock.
#[test]
fn the_qfcommit_interims_lock_is_a_leaf() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let qc = built(&due, height, Pick::Null, &keys);
    let panic = p.node.qfcommit_under_evo_layer_lock(&qc.to_bytes()).expect("V serves");
    assert_eq!(panic.as_deref(), Some("the QFCOMMIT interim entered under the evo layer's lock"));
}

/// The `fx` entries named `name` in `step`'s records of `kind`, each as `[type, hash]` or
/// `[type, hash, snapshot hash]` (the name taken off).
fn fx_named(step: &Step, kind: Kind, name: &str) -> Vec<Vec<SdValue>> {
    let mut found = Vec::new();
    for r in &step.records {
        let Record::Outcome(o) = r else {
            continue;
        };
        let Some(SdValue::Arr(fx)) = o.o().get("fx").filter(|_| o.kind() == kind) else {
            continue;
        };
        for e in fx {
            if let SdValue::Arr(e) = e
                && matches!(e.first(), Some(SdValue::Str(n)) if n.as_slice() == name.as_bytes())
            {
                found.push(e[1..].to_vec());
            }
        }
    }
    found
}

/// A TEMPLATE reply's block bytes.
fn template_block(reply: &Value) -> Vec<u8> {
    let hex = reply["block"].as_str().expect("the block's hex");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Core alone on `cut`, restored at its input clock: the session, its post and the image.
fn core_on(cut: &str, schedule: Schedule) -> Option<(CoreSut, Post, EvoImage)> {
    let img = match load_cut(cut) {
        Ok(img) => img,
        Err(LoadError::MissingDefault(_)) => return None,
        Err(LoadError::Invalid(msg)) => panic!("load_cut({cut}) failed: {msg}"),
    };
    let (mut core, _) = CoreSut::start(Pin::V24_0, schedule).expect("core");
    let c = core.restore(img.input_clock()).expect("core restore");
    Some((core, c.step.post, img))
}

/// `op` on Core alone: its step, untainted.
fn core_step(core: &mut CoreSut, op: &ChainOp) -> Step {
    let c = core.step(op).expect("Core's step");
    assert!(!c.tainted, "a tie decided Core's step");
    c.step
}

/// Core's TEMPLATE, ground and connected on Core alone: the post.
fn core_extend(core: &mut CoreSut) -> Post {
    let t = core_step(core, &ChainOp::Template);
    let block = template_block(&t.reply.outcome.expect("a template"));
    let built = BlockPlan::from_block(&block).expect("Core's template").build();
    let c = core_step(core, &ChainOp::Block(built.bytes));
    assert_eq!(c.reply.outcome, Ok(Value::Null), "the template's block is accepted");
    c.post
}

/// The cycle base height of `due`'s quorum in `w`.
fn due_base_height(w: &World, due: &Due) -> u32 {
    w.blocks[w.id(&due.quorum_hash).expect("the due quorum's base is in the model")].height
}

/// A hash in Core's RPC order.
fn display(h: &Hash) -> String {
    let mut r = *h;
    r.reverse();
    crate::chain::shape::hex(r)
}

/// Null commitments from the builder fill every window over 64 Extends on S3: each block's due
/// quorums, read from `llmq_due` and held to the model, get the builder's nulls in place of the
/// template's; both sides accept every block, and the nulls are the template's own.
#[test]
fn null_commitments_fill_every_window_over_64_extends() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let mut filled: BTreeMap<u8, usize> = BTreeMap::new();
    for _ in 0..64 {
        let due = dues(&p.due(), &p.model_slots()).expect("llmq_due is the model's");
        let height = u32::try_from(p.tip().0).expect("a height") + 1;
        let picks: Vec<Pick<'_>> = due.iter().map(|_| Pick::Null).collect();
        let ours = build_commitments(&due, height, &picks, &keys).expect("built");
        for d in &due {
            *filled.entry(d.llmq_type.to_base()).or_default() += 1;
        }
        let (_, theirs) = p.extend_with(|plan| {
            let theirs: Vec<TxPlan> =
                plan.txs.iter().filter(|t| t.tx_type == qc_tx_type()).cloned().collect();
            plan.txs.retain(|t| t.tx_type != qc_tx_type());
            plan.txs.splice(1..1, ours.iter().cloned());
            theirs
        });
        assert_eq!(theirs, ours, "{height}: the builder's nulls are the template's");
    }
    let types: Vec<u8> = filled.keys().copied().collect();
    assert_eq!(types, vec![100, 103, 106], "every enabled type had a window: {filled:?}");
}

/// A2-2: `llmq_due` never names LLMQ_TEST_V17, on each image with a schedule (S3, S3is, S4, S5,
/// S5a) at its cut and over 48 Extends, and some quorum is due on each. Only a missing S3
/// image skips the test: the others are tracked beside it.
#[test]
fn llmq_due_never_names_llmq_test_v17() {
    let v17 = LlmqType::LlmqTestV17.to_base();
    for (cut, schedule) in [
        ("S3", Schedule::S3),
        ("S3is", Schedule::S3is),
        ("S4", Schedule::S4),
        ("S5", Schedule::S5),
        ("S5a", Schedule::S5a),
    ] {
        let Some((mut core, mut post, _img)) = core_on(cut, schedule) else {
            assert_eq!(cut, "S3", "{cut}'s image is missing while S3's is present");
            return;
        };
        let mut read = 0;
        for _ in 0..=MAX_EXTENDS {
            let due = post.llmq_due.clone().expect("a live post");
            assert!(due.iter().all(|d| d.0 != v17), "{cut}: {due:?}");
            read += due.len();
            post = core_extend(&mut core);
        }
        assert!(read > 0, "{cut}: no quorum was due");
    }
}

/// `llmq_due` names each mined quorum of S3's image, at its mining block's parent, with the
/// members `keys.json` recorded from `quorum info`.
#[test]
fn llmq_due_equals_the_recorded_members_of_every_mined_quorum() {
    let Some((mut core, post, img)) = core_on("S3", Schedule::S3) else {
        return;
    };
    let w = img.world(Schedule::S3);
    let tip = post.tip.expect("a live post");
    let mut checked: BTreeMap<u8, usize> = BTreeMap::new();
    for row in img.quorums.rows.iter().filter(|r| r.members.is_some()) {
        let mined = w.blocks[row.mined].hash;
        let s = core_step(&mut core, &ChainOp::Invalidate(mined));
        assert_eq!(s.reply.outcome, Ok(Value::Null), "invalidate {}", display(&mined));
        let due = s.post.llmq_due.expect("a live post");
        let t = row.llmq_type.to_base();
        let named = due
            .iter()
            .find(|d| d.0 == t && d.1.0 == row.quorum_hash && d.2 == i32::from(row.quorum_index))
            .unwrap_or_else(|| {
                panic!("{t} {} due at its parent: {due:?}", display(&row.quorum_hash))
            });
        let members: Vec<Hash> = named.3.iter().flatten().map(|m| m.0).collect();
        assert_eq!(Some(&members), row.members.as_ref(), "{t} {}", display(&row.quorum_hash));
        *checked.entry(t).or_default() += 1;
        let back = ChainOp::Reconsider {
            hash: mined,
            ignore_chainlocks: false,
        };
        let s = core_step(&mut core, &back);
        assert_eq!(s.post.tip, Some(tip), "reconsidered back to the cut's tip");
    }
    assert_eq!(checked.keys().copied().collect::<Vec<_>>(), vec![100, 103, 106], "{checked:?}");
}

/// B11: reading `llmq_due` at a rotated window writes nothing: over two steps that change no
/// state, `llmq_s`, `persisted` and `flush_delta` stay byte-identical.
#[test]
fn llmq_due_at_a_rotated_window_leaves_the_rows_and_flushes_alone() {
    let Some((mut core, mut post, img)) = core_on("S3", Schedule::S3) else {
        return;
    };
    let rotated = LlmqType::LlmqTestDip0024.to_base();
    let mut n = 0;
    while !post
        .llmq_due
        .as_ref()
        .expect("a live post")
        .iter()
        .any(|d| d.0 == rotated && d.3.as_ref().is_some_and(|m| !m.is_empty()))
    {
        n += 1;
        assert!(n <= MAX_EXTENDS, "no rotated window within {MAX_EXTENDS} blocks");
        post = core_extend(&mut core);
    }
    let clock = img.input_clock();
    let steps: Vec<Post> =
        (0..2).map(|_| core_step(&mut core, &ChainOp::SetTime(clock)).post).collect();
    for s in &steps {
        assert_eq!(s.llmq_due, post.llmq_due, "the same window");
        assert_eq!(s.llmq_s, post.llmq_s, "llmq_s");
        assert_eq!(s.persisted, post.persisted, "persisted");
        assert_eq!(s.flush_delta, steps[0].flush_delta, "flush_delta");
    }
}

/// A reorg across a mined commitment: invalidating its block re-adds it to both pools, its `D`'s
/// `qc_remine` equal on both sides, and reconsidering erases it again, its `C`'s `qc_unmine` equal
/// (post `mineable` and `fx` judged each step).
#[test]
fn a_reorg_across_a_mined_commitment_re_adds_it_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let keys = operator_keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTestPlatform);
    let height = u32::try_from(p.tip().0).expect("a height") + 1;
    let sk = test_quorum_sk(5);
    let qc = built(&due, height, Pick::Real(full(&due, &sk)), &keys);
    deliver_and_mine(&mut p, &qc);
    let mined = p.tip().1.0;
    let entry = vec![
        SdValue::Int(i64::from(qc.llmq_type)),
        SdValue::hash(&Hash256::from_wire_bytes(qc.quorum_hash)),
    ];
    let s = p.same(&ChainOp::Invalidate(mined));
    assert_eq!(s.reply.outcome, Ok(Value::Null));
    assert_eq!(fx_named(&s, Kind::Disconnect, "qc_remine"), vec![entry.clone()], "qc_remine");
    let pool = p.post.mineable.clone().expect("a live post");
    assert_eq!(pool.commitments.len(), 1, "re-added on undo: {pool:?}");
    let s = p.same(&ChainOp::Reconsider {
        hash: mined,
        ignore_chainlocks: false,
    });
    assert_eq!(s.reply.outcome, Ok(Value::Null));
    assert_eq!(fx_named(&s, Kind::Connect, "qc_unmine"), vec![entry], "qc_unmine");
    assert_eq!(p.tip().1.0, mined);
    let pool = p.post.mineable.clone().expect("a live post");
    assert!(pool.commitments.is_empty(), "erased again: {pool:?}");
    assert_eq!(p.credited("evo.qc.reorg_remine"), 1);
}

/// `snap` fx is equal at an S3 cycle base: Extends until a block connects at a cycle base of the
/// rotated type, whose `C` carries Core's `snap` for it, judged equal to the node's.
#[test]
fn snap_fx_is_equal_at_an_s3_cycle_base() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let rotated = LlmqType::LlmqTestDip0024;
    let interval = u32::from(params(rotated).expect("enabled").dkg_interval);
    for _ in 0..=interval {
        let height = u32::try_from(p.tip().0).expect("a height") + 1;
        p.extend();
        let c = p.extended.take().expect("the Extend's block step");
        if height % interval != 0 {
            continue;
        }
        let base = SdValue::hash(&Hash256::from_wire_bytes(p.tip().1.0));
        let snaps = fx_named(&c, Kind::Connect, "snap");
        assert!(
            snaps
                .iter()
                .any(|s| s[0] == SdValue::Int(i64::from(rotated.to_base())) && s[1] == base),
            "{height}: the cycle base's snap: {snaps:?}"
        );
        return;
    }
    panic!("no cycle base within {interval} blocks");
}

mod ops;
