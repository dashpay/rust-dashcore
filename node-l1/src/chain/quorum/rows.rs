//! The quorum family's census rows a Runner session reaches (O2b-5 §1.2, §1.3; named in
//! [`super::ops`]), read off Core's step and the world.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use dash_consensus::hash::sha256d;
use dash_oracle_sys::{ChainOp, LlmqDue};
use dash_params::LlmqType;
use dash_statedigest::{Kind, Record, Value as SdValue};
use dash_types::Numeric as _;
use serde_json::Value;

use super::ops::QF_CLASS_ROWS;
use super::{Qc, enabled_types, params, qc_tx_type, read_qc_payload};
use crate::chain::build::{BlockPlan, TxPlan};
use crate::chain::credit::disconnected;
use crate::chain::generate::{Planned, What};
use crate::chain::step::Step;
use crate::chain::world::{Hash, World};

/// A rotated type's DKG interval on regtest: its cycle bases are its multiples.
fn cycle() -> Option<u32> {
    let rotated = enabled_types().into_iter().filter_map(params).find(|p| p.use_rotation);
    rotated.map(|p| u32::from(p.dkg_interval))
}

#[derive(Debug, Default)]
pub struct Rows {
    tip: Option<usize>,
    /// The cycle bases this session connected, by world id.
    bases: BTreeSet<usize>,
    /// Core's due quorums for the block after the last step.
    due: Vec<LlmqDue>,
    /// Commitment hashes a QFCOMMIT step's class named `added`, and those a TEMPLATE mined.
    added: BTreeSet<Hash>,
    listed: BTreeSet<Hash>,
    /// Each kept block's parent, by hash, and the kept blocks that credited `evo.pose.punish`.
    parents: BTreeMap<Hash, Hash>,
    punished: BTreeSet<Hash>,
}

/// Whether one of `step`'s records (of `kind`, if given) holds an `fx` entry named `name`.
pub(crate) fn has_fx(step: &Step, kind: Option<Kind>, name: &str) -> bool {
    let named = |e: &SdValue| match e {
        SdValue::Arr(e) => matches!(e.first(), Some(SdValue::Str(n)) if n == name.as_bytes()),
        _ => false,
    };
    step.records.iter().any(|r| match r {
        Record::Outcome(o) if kind.is_none_or(|k| o.kind() == k) => {
            matches!(o.o().get("fx"), Some(SdValue::Arr(fx)) if fx.iter().any(named))
        }
        _ => false,
    })
}

impl Rows {
    /// The rows `p`'s step makes, Core's `step`: a kept block's need `both` (MGR DEC-3126); a
    /// refused base's, `evo.rot.cycle_base_fail_late`, the snapshot Core's failed attempt keeps.
    pub fn see(
        &mut self,
        w: &World,
        p: &Planned,
        step: &Step,
        both: bool,
        rows: &mut Vec<&'static str>,
    ) {
        self.see_op(&p.op, step, both, rows);
        let old = self.tip.replace(w.tip).unwrap_or(w.image_tip);
        if matches!(p.what, What::Block(_)) && has_fx(step, Some(Kind::Reject), "snap") {
            rows.push("evo.rot.cycle_base_fail_late");
        } else if matches!(p.what, What::Proposal { .. }) && has_fx(step, None, "snap") {
            rows.push("evo.rot.cycle_base_proposal");
        }
        if !both {
            return;
        }
        if disconnected(w, old, w.tip).any(|id| self.bases.contains(&id)) {
            rows.push("evo.rot.reorg_across_base");
        }
        let What::Block(id) = p.what else {
            return;
        };
        if null_qc(w, id) {
            rows.push("evo.qc.null_in_window");
        }
        let h = w.blocks[id].height;
        let Some(cycle) = cycle() else {
            return;
        };
        if !h.is_multiple_of(cycle) || !has_fx(step, Some(Kind::Connect), "snap") {
            return;
        }
        rows.push("evo.rot.cycle_base_connect");
        let back = |n: u32| w.ancestry(id).find(|&a| w.blocks[a].height + n * cycle == h);
        for (n, row) in [(1, "evo.rot.quarter_reuse_c1"), (2, "evo.rot.quarter_reuse_c2")] {
            if back(n).is_some_and(|b| self.bases.contains(&b)) {
                rows.push(row);
            }
        }
        self.bases.insert(id);
    }

    /// The rows Core's step and its op show alone (plan §2.1), which the paired harness feeds
    /// too: `both` for a block both sides kept.
    pub fn see_op(&mut self, op: &ChainOp, step: &Step, both: bool, rows: &mut Vec<&'static str>) {
        if has_fx(step, None, "qc_remine") {
            rows.push("evo.qc.reorg_remine");
        }
        let reply = step.reply.outcome.as_ref().ok();
        match op {
            ChainOp::QfCommit(qc) => {
                let class = reply.and_then(|r| r.get("class")).and_then(Value::as_str);
                if class == Some("added") {
                    self.added.insert(sha256d(qc));
                }
                rows.extend(class.and_then(qf_row));
            }
            ChainOp::Template => {
                let block = reply.and_then(|r| r.get("block")).and_then(Value::as_str);
                let qcs = block.and_then(hex).map(|b| commitments(&b)).unwrap_or_default();
                self.listed.extend(qcs.iter().map(|qc| sha256d(&qc.to_bytes())));
            }
            ChainOp::Block(bytes) if both => self.kept(bytes, step, rows),
            ChainOp::Block(_) if has_fx(step, Some(Kind::Reject), "qc_unmine") => {
                rows.push("evo.qc.fail_after_process");
            }
            _ => {}
        }
        self.due = step.post.llmq_due.clone().unwrap_or_default();
    }

    fn kept(&mut self, bytes: &[u8], step: &Step, rows: &mut Vec<&'static str>) {
        let mined = |r: &Record| match r {
            Record::Outcome(o) if o.kind() == Kind::Connect => {
                matches!(o.s().get("qc"), Some(SdValue::Arr(qc)) if !qc.is_empty())
            }
            _ => false,
        };
        if step.records.iter().any(mined) {
            rows.push("evo.qc.real_mined");
        }
        let (Some(header), Ok(plan)) = (bytes.first_chunk::<80>(), BlockPlan::from_block(bytes))
        else {
            return;
        };
        let qcs = commitments(bytes);
        let hashes = qcs.iter().map(|qc| sha256d(&qc.to_bytes()));
        if hashes.into_iter().any(|h| self.added.contains(&h) && self.listed.contains(&h)) {
            rows.push("evo.qc.real_via_qfcommit_template");
        }
        let rotated =
            |qc: &Qc| params(LlmqType::from_base(qc.llmq_type)).is_some_and(|p| p.use_rotation);
        for qc in qcs.iter().filter(|qc| rotated(qc)) {
            match qc.quorum_index {
                0 => rows.push("evo.rot.qc_index0"),
                1 => rows.push("evo.rot.qc_index1"),
                _ => {}
            }
        }
        let mut out: Vec<Hash> = Vec::new();
        for qc in qcs.iter().filter(|qc| !rotated(qc)) {
            let due = self.due.iter().find(|d| d.0 == qc.llmq_type && d.1.0 == qc.quorum_hash);
            let members = due.and_then(|d| d.3.as_ref()).map_or(&[][..], Vec::as_slice);
            out.extend(members.iter().zip(&qc.valid_members).filter(|m| !m.1).map(|m| m.0.0));
        }
        let hash = crate::chain::world::header_hash(header);
        if !out.is_empty() {
            rows.extend(["evo.qc.pose_partial_valid", "evo.pose.punish"]);
            self.punished.insert(hash);
        }
        if out.iter().enumerate().any(|(i, m)| out[..i].contains(m)) {
            rows.push("evo.pose.ban");
        }
        let chain = std::iter::successors(Some(plan.prev), |h| self.parents.get(h).copied());
        if chain.into_iter().any(|h| self.punished.contains(&h)) {
            rows.push("evo.pose.decay");
        }
        self.parents.insert(hash, plan.prev);
    }
}

/// A QFCOMMIT class's census row, `evo.qfcommit.<row>` ([`QF_CLASS_ROWS`]).
fn qf_row(class: &str) -> Option<&'static str> {
    static ROWS: OnceLock<Vec<(&str, String)>> = OnceLock::new();
    let rows = ROWS.get_or_init(|| {
        QF_CLASS_ROWS.iter().map(|(c, r)| (*c, format!("evo.qfcommit.{r}"))).collect()
    });
    rows.iter().find(|(c, _)| *c == class).map(|(_, r)| r.as_str())
}

/// A block's non-null commitments.
fn commitments(bytes: &[u8]) -> Vec<Qc> {
    let txs = BlockPlan::from_block(bytes).map(|b| b.txs).unwrap_or_default();
    let qcs = txs.iter().filter(|t| t.tx_type == qc_tx_type());
    qcs.filter_map(|t| read_qc_payload(&t.extra_payload))
        .map(|q| q.1)
        .filter(|q| !q.is_null())
        .collect()
}

fn hex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Whether block `id` carries a null quorum commitment.
fn null_qc(w: &World, id: usize) -> bool {
    let plan = w.blocks[id].built.as_ref().and_then(|b| BlockPlan::from_block(&b.bytes).ok());
    let null = |t: &TxPlan| read_qc_payload(&t.extra_payload).is_some_and(|(_, qc)| qc.is_null());
    plan.is_some_and(|b| b.txs.iter().any(|t| t.tx_type == qc_tx_type() && null(t)))
}

#[cfg(all(test, feature = "sut"))]
mod tests;
