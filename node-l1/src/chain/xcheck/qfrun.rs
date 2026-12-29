//! O2b-5e-y [OPUS-ONLY] (DEC-1666), test-support: QFCOMMIT session runs for the X-check, which
//! no generated program holds (O2b-5 §3.4). Core's session on an evo schedule's cut, each block
//! built as the generator builds a plain one, with no TEMPLATE (the X-check leaves it unmapped,
//! DEC-3313 Q3). Each commitment is 5q's builder's for one of the run's own due quorums, or a
//! QFCOMMIT operator's from it (DEC-3314).

use std::collections::HashMap;

use dash_oracle_sys::{ChainOp, Pin, Post};
use dash_params::LlmqType;
use dash_testkit::keys::derive_basic_bls_key;
use serde_json::Value;

use super::SessionRun;
use crate::chain::build::{self, BlockPlan, Built, REGTEST_BITS, SPACING, VERSION_BITS_TOP};
use crate::chain::core::{CoreSut, Schedule, T_OLD, T_RECENT};
use crate::chain::evo_image::{EvoImage, load_cut};
use crate::chain::generate::{absorb, due_commitments, effects, mtp};
use crate::chain::quorum::ops::QcCx;
use crate::chain::quorum::{
    BasicSk, Due, Pick, Qc, Real, build_commitments, dues, params, read_qc_payload,
};
use crate::chain::run::Traced;
use crate::chain::step::Step;
use crate::chain::world::{Block, Hash, Held, Seq, World, display_hash};

/// Extends before a window must have opened: two DKG intervals.
const MAX_EXTENDS: usize = 48;

/// A session run being built, with the model following Core's tip.
pub struct QfRun {
    core: CoreSut,
    pub img: EvoImage,
    pub world: World,
    pub run: SessionRun,
    /// The members' operator keys, a quorum key and a wrong one.
    pub keys: HashMap<Hash, BasicSk>,
    pub sk: BasicSk,
    pub other: BasicSk,
}

impl QfRun {
    /// Core restored on `schedule`'s cut at the X-check's clock, `old` six hours later. An old
    /// run's blocks are a second past their MTP, so the session stays in IBD.
    pub fn open(schedule: Schedule, old: bool) -> Result<QfRun, String> {
        let img = load_cut(schedule.name()).map_err(|e| format!("{e:?}"))?;
        let (mut core, _) = CoreSut::start(Pin::V24_0, schedule)?;
        let clock = img.input_clock() + i64::from(old) * (T_OLD - T_RECENT);
        let restore = core.restore(clock)?.step;
        let mut world = img.world(schedule);
        world.mocktime = clock;
        world.loaded();
        let keys = img
            .keys
            .mns
            .iter()
            .map(|mn| (display_hash(&mn.protx).expect("a proTxHash"), mn.operator_sk.clone()))
            .collect();
        let sk = |seed| BasicSk::try_from(derive_basic_bls_key(&[seed; 32], 0).sk);
        Ok(QfRun {
            core,
            img,
            world,
            run: SessionRun {
                old,
                restore,
                start_muhash: None,
                trace: Vec::new(),
                end: "done",
            },
            keys,
            sk: sk(41).map_err(|e| format!("{e:?}"))?,
            other: sk(42).map_err(|e| format!("{e:?}"))?,
        })
    }

    /// Core's post after the last step.
    pub fn post(&self) -> &Post {
        self.run.trace.last().map_or(&self.run.restore.post, |t| &t.step.post)
    }

    /// `op` on Core, traced: its step.
    pub fn step(&mut self, op: ChainOp) -> Result<Step, String> {
        let c = self.core.step(&op)?;
        if c.tainted {
            return Err(format!("a tie decided {}", crate::chain::run::op_kind(&op)));
        }
        self.run.trace.push(Traced {
            op,
            step: c.step.clone(),
            muhash: None,
        });
        Ok(c.step)
    }

    /// A plain block on the tip as the generator builds one: a coinbase sealed over the due
    /// quorums' null commitments, its time the generator's (an old run's, a second past its MTP).
    fn plan(&mut self) -> Result<BlockPlan, String> {
        let w = &mut self.world;
        let parent = w.tip;
        let height = w.blocks[parent].height + 1;
        let earliest = mtp(w, parent) + 1;
        let clock = u32::try_from(w.mocktime).unwrap_or(u32::MAX);
        let time = match self.run.old {
            true => earliest,
            false => earliest.max((w.blocks[parent].time + SPACING).min(clock)),
        };
        w.tag += 1;
        let tag = w.tag;
        let mut txs = vec![build::coinbase(height, build::subsidy(height), tag)];
        txs.extend(due_commitments(w, parent, height));
        let mut plan = BlockPlan {
            prev: w.blocks[parent].hash,
            version: VERSION_BITS_TOP,
            time,
            bits: REGTEST_BITS,
            txs,
            merkle_override: None,
        };
        crate::chain::evo::seal(w, parent, &mut plan, tag, |_| {})?;
        Ok(plan)
    }

    fn add(&mut self, plan: &BlockPlan, built: &Built, kind: Held) -> usize {
        let parent = self.world.tip;
        let height = self.world.blocks[parent].height + 1;
        let (creates, spends) = match kind {
            Held::Data => effects(plan, built, height),
            _ => Default::default(),
        };
        self.world.add(Block {
            hash: built.hash,
            parent: Some(parent),
            height,
            time: plan.time,
            built: Some(built.clone()),
            creates,
            spends,
            held: kind,
            invalid: false,
            mutation: None,
            seq: Seq::Arrived,
            durable: None,
        })
    }

    /// A plain block (`QfRun::plan`) connected: the model's new tip.
    pub fn extend(&mut self) -> Result<Step, String> {
        let plan = self.plan()?;
        let built = plan.build();
        let s = self.step(ChainOp::Block(built.bytes.clone()))?;
        if s.reply.outcome != Ok(Value::Null) {
            return Err(format!("the block: {:?}", s.reply.outcome));
        }
        let id = self.add(&plan, &built, Held::Data);
        self.world.tip = id;
        let height = self.world.blocks[id].height;
        absorb(&mut self.world, id, height, &built.bytes);
        crate::chain::evo::record(&mut self.world, id)?;
        Ok(s)
    }

    /// A plain block proposed.
    pub fn propose(&mut self) -> Result<Step, String> {
        let built = self.plan()?.build();
        self.step(ChainOp::Proposal(built.bytes))
    }

    /// A header-only child of the tip: in Core's index, off the active chain, and in the model.
    pub fn fork_header(&mut self) -> Result<Hash, String> {
        let mut plan = self.plan()?;
        plan.time += 1;
        let side = plan.build();
        self.step(ChainOp::Header(side.header))?;
        self.add(&plan, &side, Held::Header);
        Ok(side.hash)
    }

    /// Core's due quorums for the next block, matched to the model's.
    pub fn dues(&self) -> Result<Vec<Due>, String> {
        let tip = self.world.tip;
        let slots =
            self.world.quorums.due_slots(&self.world, tip, self.world.blocks[tip].height + 1);
        dues(self.post().llmq_due.as_deref().unwrap_or_default(), &slots)
    }

    /// Extends until the next block has a due quorum of `t` with members: that quorum.
    pub fn extend_to_due(&mut self, t: LlmqType) -> Result<Due, String> {
        for _ in 0..MAX_EXTENDS {
            if let Some(d) =
                self.dues()?.into_iter().find(|d| d.llmq_type == t && !d.members.is_empty())
            {
                return Ok(d);
            }
            self.extend()?;
        }
        Err(format!("no due {t:?} quorum within {MAX_EXTENDS} blocks"))
    }

    /// `due`'s commitment for the next block, every member valid and signing.
    pub fn full(&self, due: &Due) -> Result<Qc, String> {
        let size = usize::from(params(due.llmq_type).ok_or("a disabled type")?.size);
        let bits: Vec<bool> = (0..size).map(|i| i < due.members.len()).collect();
        let pick = Pick::Real(Real {
            valid_members: bits.clone(),
            signers: bits,
            quorum_sk: &self.sk,
            vvec_hash: [7; 32],
        });
        let height = self.world.blocks[self.world.tip].height + 1;
        let txs = build_commitments(std::slice::from_ref(due), height, &[pick], &self.keys)
            .map_err(|e| format!("{e:?}"))?;
        Ok(read_qc_payload(&txs[0].extra_payload).ok_or("a commitment payload")?.1)
    }

    /// The QFCOMMIT operators' context for the next block, aimed at `due[pick]`.
    pub fn cx<'a>(&'a self, due: &'a [Due], pick: usize, delivered: Option<&'a Qc>) -> QcCx<'a> {
        QcCx {
            world: &self.world,
            parent: self.world.tip,
            due,
            pick,
            keys: &self.keys,
            quorum_sk: &self.sk,
            other_sk: &self.other,
            salt: 0,
            delivered,
        }
    }

    /// QFCOMMIT `qc`: Core's step.
    pub fn qfcommit(&mut self, qc: &Qc) -> Result<Step, String> {
        self.step(ChainOp::QfCommit(qc.to_bytes()))
    }
}
