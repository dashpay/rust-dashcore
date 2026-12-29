//! O2b-5d phase 1 [OPUS-ONLY]: §1.2's and §1.3's operators, the PoSe picks and S4's cycle bases
//! on Core's TEMPLATE replies against the node: each step run on both sides and judged equal
//! (`fx`, post `llmq_s`, `mineable` and `mnl` included), each operator's block rejected with its
//! own reject and each QFCOMMIT operator answered with its own class.

use super::*;
use crate::chain::quorum::ops::{
    QC_OPS, QF_OPS, QcCx, QcOp, QfOp, Skip, common_member, pose_commitment,
};
use crate::chain::world::{Block, Held, Seq};

/// The operators' keys: the members' operator keys, a quorum key and a wrong one.
struct Keys {
    keys: HashMap<Hash, BasicSk>,
    sk: BasicSk,
    other: BasicSk,
}

fn keys(img: &EvoImage) -> Keys {
    Keys {
        keys: operator_keys(img),
        sk: test_quorum_sk(11),
        other: test_quorum_sk(12),
    }
}

fn op(name: &str) -> &'static QcOp {
    QC_OPS.iter().find(|op| op.name == name).expect("an operator")
}

fn qf(name: &str) -> &'static QfOp {
    QF_OPS.iter().find(|op| op.name == name).expect("a QFCOMMIT operator")
}

impl Pair {
    /// `op` on both sides, judged the same, or the same but for a queue drain both sides show:
    /// a reorg of more than [`QUEUE_LIMIT`](crate::chain::diff::QUEUE_LIMIT) blocks, which the
    /// runner judges so too.
    fn same_or_drained(&mut self, op: &ChainOp) -> Step {
        let (c, n) = self.both(op);
        match judge(&c, &n, &[]) {
            Judgement::Same(_) | Judgement::Refused(crate::chain::run::Refused::QueueDrain, _) => c,
            j => panic!("{} at {:?}: {j:?}", crate::chain::run::op_kind(op), c.post.tip),
        }
    }

    fn dues_now(&self) -> Vec<Due> {
        dues(&self.due(), &self.model_slots()).expect("llmq_due is the model's")
    }

    fn next_height(&self) -> u32 {
        u32::try_from(self.tip().0).expect("a height") + 1
    }

    /// Extends until the next block's height is `want` modulo `interval`.
    fn extend_to_offset(&mut self, interval: u32, want: u32) {
        while self.next_height() % interval != want {
            self.extend();
        }
    }

    /// The commitment context of the block after the tip, targeting `due[pick]`.
    fn cx<'a>(&'a self, k: &'a Keys, due: &'a [Due], pick: usize, salt: u64) -> QcCx<'a> {
        QcCx {
            world: &self.world,
            parent: self.world.tip,
            due,
            pick,
            keys: &k.keys,
            quorum_sk: &k.sk,
            other_sk: &k.other,
            salt,
            delivered: None,
        }
    }

    /// Core's TEMPLATE judged on both sides, `op` applied to it, the block submitted to both and
    /// judged the same: Core's step. The block stays off the model.
    fn mutated(&mut self, op: &QcOp, k: &Keys, pick: usize, salt: u64) -> Result<Step, Skip> {
        let due = self.dues_now();
        let (t, _) = self.judged(&ChainOp::Template);
        let reply = t.reply.outcome.expect("a template");
        let mut plan = BlockPlan::from_block(&template_block(&reply)).expect("Core's template");
        (op.apply)(&mut plan, &self.cx(k, &due, pick, salt))?;
        Ok(self.same(&ChainOp::Block(plan.build().bytes)))
    }

    /// [`Pair::mutated`], Core's reply asserted to be `op`'s reject.
    fn rejected(&mut self, op: &QcOp, k: &Keys, pick: usize, salt: u64) -> Step {
        let s = self.mutated(op, k, pick, salt).unwrap_or_else(|s| panic!("{}: {s:?}", op.name));
        assert_eq!(s.reply.outcome, Ok(Value::from(op.reject)), "{} at {}", op.name, op.site);
        s
    }

    /// A header-only child of the tip, a second block at the next height: in Core's index, off
    /// the active chain, and in the model as header-only.
    fn fork_header(&mut self) -> Hash {
        let (t, _) = self.judged(&ChainOp::Template);
        let reply = t.reply.outcome.expect("a template");
        let mut plan = BlockPlan::from_block(&template_block(&reply)).expect("Core's template");
        plan.time += 1;
        let side = plan.build();
        self.same(&ChainOp::Header(side.header));
        let parent = self.world.tip;
        let height = self.world.blocks[parent].height + 1;
        self.world.add(Block {
            hash: side.hash,
            parent: Some(parent),
            height,
            time: plan.time,
            built: Some(side.clone()),
            creates: Vec::new(),
            spends: Vec::new(),
            held: Held::Header,
            invalid: false,
            mutation: None,
            seq: Seq::Arrived,
            durable: None,
        });
        side.hash
    }

    fn pick_of(&self, t: LlmqType, index: i16) -> usize {
        self.dues_now()
            .iter()
            .position(|d| d.llmq_type == t && d.quorum_index == index && !d.members.is_empty())
            .expect("the due quorum with members")
    }
}

/// The `fx` entries named `name` in any of `step`'s records.
fn fx_any(step: &Step, name: &str) -> Vec<Vec<SdValue>> {
    [Kind::Connect, Kind::Reject, Kind::Disconnect]
        .into_iter()
        .flat_map(|k| fx_named(step, k, name))
        .collect()
}

/// The operators whose applies take a salt for their variants.
const SALTED: [&str; 6] = [
    "qc_payload_height",
    "qc_invalid_null",
    "qc_too_few_signers",
    "qc_tx_version",
    "rot_signer_bit_false",
    "rot_wrong_quorum_index",
];

/// §1.2's 18 block operators each reach their reject on S3, on both sides alike: out of every
/// window, at an LLMQ_TEST due, and once that quorum is mined.
/// In the window, the CbTx flip on the block mining a delivered commitment is refused after
/// that commitment was processed, and at the oracle pin (dash-oracle-sys/pins.txt) the pool
/// erase waits for a connected block: no fx `qc_unmine` on either side, and the same bytes
/// delivered again are a pool entry, then mined.
#[test]
fn each_s3_block_operator_reaches_its_reject_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let k = keys(&p.img);
    let mut reached = Vec::new();
    p.extend_to_offset(24, 21);
    for name in ["qc_not_allowed", "cbtx_quorummerkleroot"] {
        p.rejected(op(name), &k, 0, 0);
        reached.push(name);
    }
    let due = p.extend_to_due(LlmqType::LlmqTest);
    p.fork_header();
    let pick = p.pick_of(LlmqType::LlmqTest, 0);
    let late = ["qc_not_allowed", "cbtx_quorummerkleroot", "qc_remine_same_chain"];
    for op in QC_OPS.iter().filter(|op| !op.name.starts_with("rot_") && !late.contains(&op.name)) {
        for salt in 0..if SALTED.contains(&op.name) {
            2
        } else {
            1
        } {
            p.rejected(op, &k, pick, salt);
        }
        reached.push(op.name);
    }
    let height = p.next_height();
    let qc = built(&due, height, Pick::Real(full(&due, &k.sk)), &k.keys);
    let (class, _) = p.qfcommit(&qc.to_bytes());
    assert_eq!(class, "added");
    let failed = op("cbtx_quorummerkleroot");
    let (t, _) = p.judged(&ChainOp::Template);
    let reply = t.reply.outcome.expect("a template");
    let mut plan = BlockPlan::from_block(&template_block(&reply)).expect("Core's template");
    (failed.apply)(&mut plan, &p.cx(&k, &p.dues_now(), pick, 0)).expect("the CbTx flip");
    let (c, n) = p.both(&ChainOp::Block(plan.build().bytes));
    assert_eq!(c.reply.outcome, Ok(Value::from(failed.reject)), "in the window");
    for (side, s) in [("core", &c), ("node", &n.step)] {
        assert_eq!(fx_named(s, Kind::Reject, "qc_unmine"), Vec::<Vec<SdValue>>::new(), "{side}");
    }
    let j = judge(&c, &n, &[]);
    assert!(matches!(j, Judgement::Same(_)), "{j:?}");
    assert_eq!(p.credited("evo.qc.fail_after_process"), 0);
    let (class, _) = p.qfcommit(&qc.to_bytes());
    assert_eq!(class, "pool-entry", "the refused block left it mineable");
    mine_pooled(&mut p, &qc);
    assert!(mining_phase(&params(LlmqType::LlmqTest).expect("configured"), p.next_height()));
    p.rejected(op("qc_remine_same_chain"), &k, 0, 0);
    reached.push("qc_remine_same_chain");
    assert_eq!(reached.len(), 18, "{reached:?}");
}

/// §1.2's QFCOMMIT operators each reach their class on both sides with equal replies, then the
/// target's own commitment is added, its re-delivery is a pool entry, and once mined it is
/// mined.
#[test]
fn each_qfcommit_operator_reaches_its_class_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let k = keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    p.fork_header();
    let pick = p.pick_of(LlmqType::LlmqTest, 0);
    let dues = p.dues_now();
    let mut classes = Vec::new();
    let late = ["qfcommit_existing_pool_entry", "qfcommit_mined"];
    for op in QF_OPS.iter().filter(|op| !late.contains(&op.name)) {
        let qc =
            (op.build)(&p.cx(&k, &dues, pick, 0)).unwrap_or_else(|s| panic!("{}: {s:?}", op.name));
        let (class, _) = p.qfcommit(&qc.to_bytes());
        assert_eq!(class, op.class, "{} at {}", op.name, op.site);
        classes.push(class);
    }
    let good = built(&due, p.next_height(), Pick::Real(full(&due, &k.sk)), &k.keys);
    assert_eq!(p.qfcommit(&good.to_bytes()).0, "added");
    let again = (qf("qfcommit_existing_pool_entry").build)(&QcCx {
        delivered: Some(&good),
        ..p.cx(&k, &dues, pick, 0)
    })
    .expect("built");
    assert_eq!(p.qfcommit(&again.to_bytes()).0, "pool-entry");
    p.extend();
    let mined = (qf("qfcommit_mined").build)(&p.cx(&k, &[], 0, 0)).expect("built");
    assert_eq!(p.qfcommit(&mined.to_bytes()).0, "mined");
    assert_eq!(classes.len(), 7);
    for (_, row) in crate::chain::quorum::ops::QF_CLASS_ROWS {
        assert_eq!(p.credited(&format!("evo.qfcommit.{row}")), 1, "{row}");
    }
}

/// §1.3's rotation operators each reach their reject on S4 on both sides, for quorum index 0
/// and 1, with `qc_commitment_version`'s rotated variant judged at index 0 only (at index 1 it
/// asserts the Skip: version 3 names no quorum index); the failed cycle base's `snap` is in
/// Core's step and judged equal (CH7 D8: stored before the failure).
#[test]
fn each_rotation_operator_reaches_its_reject_on_s4() {
    let Some(mut p) = Pair::open_on(Schedule::S4) else {
        return;
    };
    let k = keys(&p.img);
    p.extend_to_offset(24, 0);
    let failed = p.rejected(op("rot_cycle_base_fail_late"), &k, 0, 0);
    assert!(!fx_any(&failed, "snap").is_empty(), "the failed base's snapshot");
    p.extend_to_due(LlmqType::LlmqTestDip0024);
    for index in [0, 1] {
        let pick = p.pick_of(LlmqType::LlmqTestDip0024, index);
        for name in [
            "rot_wrong_quorum_index",
            "rot_members_from_old_cycle",
            "rot_signer_bit_false",
            "qc_commitment_version",
        ] {
            // A version-3 payload carries no quorumIndex (llmq/commitment.h:102-105 at the
            // oracle pin), so a rotated commitment at index 1 has no version-3 form to judge.
            if name == "qc_commitment_version" && index == 1 {
                assert_eq!(
                    p.mutated(op(name), &k, pick, 0).err(),
                    Some(Skip("version 3 names no quorum index"))
                );
                continue;
            }
            for salt in 0..if SALTED.contains(&name) {
                2
            } else {
                1
            } {
                p.rejected(op(name), &k, pick, salt);
            }
        }
    }
}

/// Carry 5q phase 2 n5 and `evo.rot.qc_index0`/`qc_index1`: both rotated quorums of a window
/// delivered by QFCOMMIT, so the pools hold two entries (post `mineable` judged with both), and
/// the next template mines both on both sides.
#[test]
fn two_rotated_commitments_in_the_pools_are_mined_together_on_s4() {
    let Some(mut p) = Pair::open_on(Schedule::S4) else {
        return;
    };
    let k = keys(&p.img);
    p.extend_to_due(LlmqType::LlmqTestDip0024);
    let height = p.next_height();
    let rotated: Vec<Due> =
        p.dues_now().into_iter().filter(|d| d.llmq_type == LlmqType::LlmqTestDip0024).collect();
    assert_eq!(rotated.iter().map(|d| d.quorum_index).collect::<Vec<_>>(), [0, 1]);
    let sks = [test_quorum_sk(13), test_quorum_sk(14)];
    let qcs: Vec<Qc> = rotated
        .iter()
        .zip(&sks)
        .map(|(d, sk)| built(d, height, Pick::Real(full(d, sk)), &k.keys))
        .collect();
    for qc in &qcs {
        assert_eq!(p.qfcommit(&qc.to_bytes()).0, "added");
    }
    let pool = p.post.mineable.clone().expect("a live post");
    assert_eq!(pool.commitments.len(), 2, "two pool entries: {pool:?}");
    let commitments = p.extend();
    for qc in &qcs {
        let mut h = dash_consensus::hash::sha256d(&qc.to_bytes());
        h.reverse();
        let hash = Value::String(crate::chain::shape::hex(h));
        assert!(commitments.iter().any(|c| c[4] == hash), "mined: {commitments:?}");
    }
    let pool = p.post.mineable.clone().expect("a live post");
    assert!(pool.commitments.is_empty(), "erased: {pool:?}");
    for row in ["evo.rot.qc_index0", "evo.rot.qc_index1"] {
        assert_eq!(p.credited(row), 1, "{row}");
    }
}

/// Carry 5q phase 2 Q7: at an S4 cycle base, Core's TEMPLATE writes the unmined base's
/// snapshot row; the node builds its own template there, judged byte-identical, with an equal
/// post `llmq_s`. The base then connects with equal `snap`.
#[test]
fn a_cycle_base_template_writes_the_same_snapshot_row_on_both_sides() {
    let Some(mut p) = Pair::open_on(Schedule::S4) else {
        return;
    };
    p.extend_to_offset(24, 0);
    let before = p.post.llmq_s;
    let (t, skipped) = p.judged(&ChainOp::Template);
    assert_eq!(skipped.template_commitments, 1);
    assert!(t.reply.outcome.is_ok(), "a template");
    assert_ne!(p.post.llmq_s, before, "Core's TEMPLATE wrote the base's row");
    p.extend();
    let c = p.extended.take().expect("the base's step");
    let base = SdValue::hash(&Hash256::from_wire_bytes(p.tip().1.0));
    let rotated = SdValue::Int(i64::from(LlmqType::LlmqTestDip0024.to_base()));
    let snaps = fx_named(&c, Kind::Connect, "snap");
    assert!(snaps.iter().any(|s| s[0] == rotated && s[1] == base), "{snaps:?}");
}

/// A reorg back across an S4 cycle base and a mined commitment of its cycle, and forward again:
/// each step judged equal on both sides (`fx`, post `llmq_s` and `mineable`; the reorg's queue
/// drain, over [`QUEUE_LIMIT`](crate::chain::diff::QUEUE_LIMIT) blocks, as the runner allows). The disconnects
/// re-add the commitment to both pools (`D`'s `qc_remine`), the reconnects erase it again (`C`'s
/// `qc_unmine`), and `llmq_s` is back where it was.
#[test]
fn a_reorg_across_a_cycle_base_pairs_on_both_sides() {
    let Some(mut p) = Pair::open_on(Schedule::S4) else {
        return;
    };
    let k = keys(&p.img);
    p.extend_to_offset(24, 0);
    p.extend();
    let (base_height, base) = (p.tip().0, p.tip().1.0);
    let rotated = LlmqType::LlmqTestDip0024;
    p.extend_to_due(rotated);
    let height = p.next_height();
    let due = p
        .dues_now()
        .into_iter()
        .find(|d| d.llmq_type == rotated && d.quorum_index == 0)
        .expect("the cycle's first rotated due");
    assert_eq!(due.quorum_hash, base, "the base's quorum");
    let qc = built(&due, height, Pick::Real(full(&due, &test_quorum_sk(17))), &k.keys);
    deliver_and_mine(&mut p, &qc);
    p.extend();
    let tip = p.tip();
    let rows = p.post.llmq_s;
    let entry = vec![
        SdValue::Int(i64::from(qc.llmq_type)),
        SdValue::hash(&Hash256::from_wire_bytes(qc.quorum_hash)),
    ];
    let down = p.same_or_drained(&ChainOp::Invalidate(base));
    assert_eq!(down.reply.outcome, Ok(Value::Null));
    assert_eq!(p.tip().0 + 1, base_height, "back below the base");
    assert_eq!(fx_named(&down, Kind::Disconnect, "qc_remine"), vec![entry.clone()], "qc_remine");
    let pool = p.post.mineable.clone().expect("a live post");
    assert_eq!(pool.commitments.len(), 1, "re-added on undo: {pool:?}");
    let up = p.same_or_drained(&ChainOp::Reconsider {
        hash: base,
        ignore_chainlocks: false,
    });
    assert_eq!(up.reply.outcome, Ok(Value::Null));
    assert_eq!(p.tip(), tip);
    assert_eq!(fx_named(&up, Kind::Connect, "qc_unmine"), vec![entry], "qc_unmine");
    let pool = p.post.mineable.clone().expect("a live post");
    assert!(pool.commitments.is_empty(), "erased again: {pool:?}");
    assert_eq!(p.post.llmq_s, rows, "the rows after the reorg");
}

/// The P4b plant's paired preview (W-P4b is 5e's): a node that drops a failed attempt's
/// snapshots differs from Core at `rot_cycle_base_fail_late`, in its `snap`.
#[cfg(feature = "planted")]
#[test]
fn p4b_planted_node_differs_at_a_failed_cycle_base() {
    let Some(img) = (match load_cut(Schedule::S4.name()) {
        Ok(img) => Some(img),
        Err(LoadError::MissingDefault(_)) => None,
        Err(e) => panic!("image: {e}"),
    }) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut node, _) = NodeSide::start(Pin::V24_0, Schedule::S4, dir.path()).expect("node");
    node.with_plant(dashd_chainstate::Planted::P4b);
    let (mut core, _) = CoreSut::start(Pin::V24_0, Schedule::S4).expect("core");
    let n = node.restore(img.input_clock()).expect("node restore");
    let c = core.restore(img.input_clock()).expect("core restore");
    assert!(matches!(judge(&c.step, &n, &[]), Judgement::Same(_)), "restore");
    let world = img.world(Schedule::S4);
    let mut p = Pair {
        core,
        node,
        img,
        world,
        post: c.step.post,
        extended: None,
        rows: rows::Rows::default(),
        credited: BTreeMap::new(),
        _dir: dir,
    };
    let k = keys(&p.img);
    p.extend_to_offset(24, 0);
    let due = p.dues_now();
    let (t, _) = p.judged(&ChainOp::Template);
    let mut plan = BlockPlan::from_block(&template_block(&t.reply.outcome.expect("a template")))
        .expect("a plan");
    (op("rot_cycle_base_fail_late").apply)(&mut plan, &p.cx(&k, &due, 0, 0)).expect("a base");
    let (c, n) = p.both(&ChainOp::Block(plan.build().bytes));
    assert!(!fx_any(&c, "snap").is_empty(), "Core keeps the failed base's snapshot");
    assert!(fx_any(&n.step, "snap").is_empty(), "the planted node drops it");
    assert!(!matches!(judge(&c, &n, &[]), Judgement::Same(_)), "W-P4b's divergence");
}

fn with_members(due: &[Due], t: LlmqType) -> Option<&Due> {
    due.iter().find(|d| d.llmq_type == t && !d.members.is_empty())
}

/// The payout script of the masternode `pro_tx`, from its ProRegTx in the image.
fn payout_script(img: &EvoImage, pro_tx: &Hash) -> Vec<u8> {
    let mn = img
        .keys
        .mns
        .iter()
        .find(|mn| display_hash(&mn.protx).as_ref() == Some(pro_tx))
        .expect("an image MN");
    let record = &img.blocks[mn.registered_height as usize - 1];
    let block = decode_block(&mut record.bytes.as_slice()).expect("a block").into_value();
    block
        .txs()
        .iter()
        .filter(|tx| tx.txid().as_bytes() == pro_tx)
        .find_map(|tx| match tx.payload()?.ok()?.payload() {
            SpecialPayload::ProviderRegister(reg) => Some(reg.script_payout().as_bytes().to_vec()),
            _ => None,
        })
        .expect("the ProRegTx")
}

/// The output scripts of the tip's coinbase.
fn coinbase_scripts(p: &Pair) -> Vec<Vec<u8>> {
    let bytes = p.world.blocks[p.world.tip].built_bytes();
    let plan = BlockPlan::from_block(&bytes).expect("the tip");
    plan.txs[0].outputs.iter().map(|(_, s)| s.clone()).collect()
}

/// S3's first superblock height: S3's paired Extends stay below it.
const SUPERBLOCK: u32 = 1500;

/// Extends after a PoSe block: past the decay of one punish (66) and over five payment cycles.
const AFTER_POSE: usize = 70;

/// `evo.pose.punish` and `evo.pose.decay`: an LLMQ_TEST commitment with one member's valid bit
/// false, mined on both sides alike, then 70 Extends over which its penalty (66) decays one a
/// block (deterministicmns.cpp:285, :313), every step judged with `mnl` (which carries each
/// MN's penalty). The node's list shows the punished member's penalty rise over its decay
/// across the block and its fall to 0 one a block. A punished MN is not banned: it is paid
/// again.
#[test]
fn a_pose_punish_decays_alike_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let k = keys(&p.img);
    let due = p.extend_to_due(LlmqType::LlmqTest);
    let dues = p.dues_now();
    let pick = dues.iter().position(|d| *d == due).expect("the due");
    let punished = due.members[0];
    let qc = pose_commitment(&p.cx(&k, &dues, pick, 0), &punished).expect("PoSe");
    let penalty = |p: &Pair| {
        let list = p.node.tip_list().expect("the node serves");
        list.get(&dash_dml::ProTxHash::from(punished)).expect("listed").hot.pose_penalty
    };
    let before = penalty(&p);
    deliver_and_mine(&mut p, &qc);
    let mut last = penalty(&p);
    assert!(last > 0, "the punished member's penalty after the block: {last}");
    assert!(last > (before - 1).max(0), "the punish across the block: {before} to {last}");
    let script = payout_script(&p.img, &punished);
    let mut paid = 0;
    for _ in 0..AFTER_POSE {
        p.extend();
        let now = penalty(&p);
        assert_eq!(now, (last - 1).max(0), "the penalty falls one a block");
        last = now;
        paid += usize::from(coinbase_scripts(&p).contains(&script));
    }
    assert_eq!(last, 0, "the penalty decayed");
    assert!(paid > 0, "a punished MN is still paid");
    assert_eq!(p.credited("evo.pose.punish"), 1);
    assert_eq!(p.credited("evo.pose.decay"), AFTER_POSE);
}

/// `evo.pose.ban`: a member of both the LLMQ_TEST and the LLMQ_TEST_PLATFORM due quorums
/// punished by both commitments of one block (66 + 66 ≥ 100: banned, deterministicmns.cpp:285),
/// mined on both sides alike from two pool entries, every step judged with `mnl`. A banned MN
/// is never paid over the 70 blocks after.
#[test]
fn a_pose_ban_from_two_commitments_pairs_on_both_sides() {
    let Some(mut p) = Pair::open() else {
        return;
    };
    let k = keys(&p.img);
    let plain = [LlmqType::LlmqTest, LlmqType::LlmqTestPlatform];
    let shared = |d: &[Due]| match (with_members(d, plain[0]), with_members(d, plain[1])) {
        (Some(a), Some(b)) => common_member(a, b),
        _ => None,
    };
    let mut tries = 0;
    let member = loop {
        if let Some(m) = shared(&p.dues_now()) {
            break m;
        }
        tries += 1;
        assert!(
            p.next_height() + AFTER_POSE as u32 + 1 < SUPERBLOCK,
            "no shared member before the superblock ({tries} Extends)"
        );
        p.extend();
    };
    let dues = p.dues_now();
    let sks = [test_quorum_sk(15), test_quorum_sk(16)];
    for (t, sk) in plain.iter().zip(&sks) {
        let pick = dues.iter().position(|d| d.llmq_type == *t).expect("due");
        let cx = QcCx {
            quorum_sk: sk,
            ..p.cx(&k, &dues, pick, 0)
        };
        let qc = pose_commitment(&cx, &member).expect("a PoSe commitment");
        assert_eq!(p.qfcommit(&qc.to_bytes()).0, "added");
    }
    let pool = p.post.mineable.clone().expect("a live post");
    assert_eq!(pool.commitments.len(), 2, "two pool entries: {pool:?}");
    p.extend();
    let script = payout_script(&p.img, &member);
    for n in 0..AFTER_POSE {
        p.extend();
        assert!(!coinbase_scripts(&p).contains(&script), "{n} blocks after: a banned MN paid");
    }
    assert_eq!(p.credited("evo.pose.ban"), 1);
}
