//! O2b-5d [OPUS-ONLY]: DESIGN-O2b-5 §1.2's 18 commitment operators and 9 QFCOMMIT operators,
//! §1.3's 4 rotation operators and the PoSe picks, on 5q's builder, with their census rows.
//!
//! Each block operator rewrites a block's commitments ([`QcOp::apply`]) so that Core rejects it
//! at its site; the sites are at the oracle pin (dash-oracle-sys/pins.txt): `llmq/commitment.cpp`,
//! `llmq/blockprocessor.cpp` and `evo/specialtxman.cpp`. A commitment an operator only needs
//! to fail before its members are read is a shell; one that must reach the BLS queue is
//! built by [`build_commitments`] from Core's `llmq_due` members.

use dash_params::LlmqType;
use dash_pkc::bls::{BlsPkBytes, BlsSigBytes, BlsSigId};
use dash_types::Numeric as _;

use super::{
    BasicSk, Due, OperatorKeys, Pick, Qc, Real, build_commitments, build_one, check_evo_apply,
    enabled_types, mining_phase, params, pose_punish, qc_slot, qc_tx, qc_tx_type, read_qc_payload,
    rotation_enabled,
};
use crate::chain::build::{BlockPlan, TxPlan};
use crate::chain::world::{Hash, Held, World};

/// A `CbTx` payload's `merkleRootMNList`: after its version (2) and height (4).
const CBTX_MN_ROOT: usize = 6;
/// A `CbTx` payload's `merkleRootQuorums`, after `merkleRootMNList`.
const CBTX_QUORUM_ROOT: usize = 38;
/// A type value regtest does not define (DEC-1666 (e)).
const UNDEFINED_TYPE: u8 = 0xee;
/// A quorum hash no block has.
const UNKNOWN_HASH: Hash = [0xab; 32];

/// Why an operator does not apply to a block: it selects nothing, as an unused bank slot does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Skip(pub &'static str);

/// What a commitment operator reads.
pub struct QcCx<'a> {
    pub world: &'a World,
    /// The block's parent; for a QFCOMMIT, the tip.
    pub parent: usize,
    /// Core's `llmq_due` for the block after `parent`, held to the model ([`super::dues`]).
    pub due: &'a [Due],
    /// The due quorum the operator targets: `due[pick % due.len()]`.
    pub pick: usize,
    pub keys: &'a dyn OperatorKeys,
    /// The quorum key of a commitment the harness builds.
    pub quorum_sk: &'a BasicSk,
    /// Another key: `qc_quorum_sig`'s wrong one.
    pub other_sk: &'a BasicSk,
    /// Picks among an operator's values.
    pub salt: u64,
    /// The commitment the step before delivered by QFCOMMIT.
    pub delivered: Option<&'a Qc>,
}

impl QcCx<'_> {
    pub fn height(&self) -> u32 {
        self.world.blocks[self.parent].height + 1
    }

    fn target(&self) -> Result<&Due, Skip> {
        match self.due.len() {
            0 => Err(Skip("no due quorum")),
            n => Ok(&self.due[self.pick % n]),
        }
    }

    /// The target, if its type is not rotated at this height.
    fn plain(&self) -> Result<&Due, Skip> {
        let due = self.target()?;
        if rotated(due.llmq_type, self.height()) {
            return Err(Skip("a rotated due"));
        }
        Ok(due)
    }

    fn rotated(&self) -> Result<&Due, Skip> {
        let due = self.target()?;
        if !rotated(due.llmq_type, self.height()) {
            return Err(Skip("a non-rotated due"));
        }
        Ok(due)
    }

    /// The due quorum `aim` selects.
    pub fn aimed(&self, aim: Aim) -> Result<&Due, Skip> {
        match aim {
            Aim::Any => self.target(),
            Aim::Plain => self.plain(),
            Aim::Rotated => self.rotated(),
        }
    }

    /// The hash of `parent`'s ancestor at `height`.
    fn hash_at(&self, height: u32) -> Option<Hash> {
        self.world.ancestor(self.parent, height).map(|id| self.world.blocks[id].hash)
    }
}

fn rotated(t: LlmqType, height: u32) -> bool {
    params(t).is_some_and(|p| rotation_enabled(&p, height - 1))
}

fn interval(t: LlmqType) -> u32 {
    params(t).map_or(1, |p| u32::from(p.dkg_interval))
}

/// A block operator (§1.2, §1.3).
pub struct QcOp {
    pub name: &'static str,
    pub reject: &'static str,
    /// Core's reject site at the pin.
    pub site: &'static str,
    /// The site's census row (`<file>:<function>#<ordinal>:<template>`, plan §6.1).
    pub occurrence: &'static str,
    /// What the apply does to the block's due commitments, which the evo plan check allows.
    pub carry: Carry,
    /// The due quorum the apply targets.
    pub aim: Aim,
    pub apply: fn(&mut BlockPlan, &QcCx<'_>) -> Result<(), Skip>,
}

/// A QFCOMMIT operator (§1.2): the commitment it delivers and the class Core gives it.
pub struct QfOp {
    pub name: &'static str,
    /// The shim's class name.
    pub class: &'static str,
    pub site: &'static str,
    pub build: fn(&QcCx<'_>) -> Result<Qc, Skip>,
}

/// What a block operator's row declares it does to the block's due commitments (MGR DEC-3103).
/// The generator's evo plan check allows that and nothing more; a row that declares nothing is
/// held to [`check_evo_apply`] as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carry {
    /// No allowance.
    Exact,
    /// The targeted due commitment is rewritten in place and keeps its (type, quorumIndex).
    Rewrite,
    /// The targeted due commitment is rewritten in place and may name another slot.
    RewriteSlot,
    /// The targeted due commitment is dropped.
    Drop,
}

/// Which due quorum a block operator targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aim {
    Any,
    /// Only a type not rotated at the block's height.
    Plain,
    /// Only a rotated type.
    Rotated,
}

/// A row's allowance on one block: its declaration and the slot of the due it targets. Only
/// [`QcOp::declared`] makes one, from the row's static carry, so no caller can widen a row's
/// allowance:
///
/// ```compile_fail
/// use node_l1::chain::quorum::ops::{Carry, Declared};
/// let _ = Declared { carry: Carry::Drop, slot: (100, 0) };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declared {
    carry: Carry,
    slot: (u8, i16),
}

impl Declared {
    /// A hand-built declaration, for the check's own test cases.
    #[cfg(test)]
    pub(crate) fn new(carry: Carry, slot: (u8, i16)) -> Declared {
        Declared {
            carry,
            slot,
        }
    }
}

impl QcOp {
    /// The row's allowance on the block `cx` builds: `None` if the row declares nothing or no
    /// due quorum is its aim there. A caller checks it only on a plan the row's apply returned
    /// `Ok` on; a skipped apply leaves the plan as it was, which needs no allowance.
    pub fn declared(&self, cx: &QcCx<'_>) -> Option<Declared> {
        if self.carry == Carry::Exact {
            return None;
        }
        let due = cx.aimed(self.aim).ok()?;
        Some(Declared {
            carry: self.carry,
            slot: (due.llmq_type.to_base(), due.quorum_index),
        })
    }

    /// Whether the row's apply builds on `plan` under `cx`: the apply on a copy, so it looks up
    /// the same target in the same block and leaves `plan` as it is. A builder whose row is
    /// ready cannot then skip on that block.
    pub fn ready(&self, plan: &BlockPlan, cx: &QcCx<'_>) -> bool {
        (self.apply)(&mut plan.clone(), cx).is_ok()
    }
}

/// The evo plan check (DEC-1666) on a block operator's apply, under its row's declaration (MGR
/// DEC-3103). With none it is [`check_evo_apply`]. With one, the due commitment at the declared
/// slot in `before` is the only transaction the position match covers: a rewrite leaves a
/// commitment at its position (in the same slot unless the row declares a slot change) that
/// repeats no special transaction of the block or the parent; a drop removes exactly it. That
/// position then counts as carried, and [`check_evo_apply`] holds the rest by txid as before.
pub fn check_qc_apply(
    declared: Option<Declared>,
    before: &[TxPlan],
    after: &[TxPlan],
    parent: &[TxPlan],
) -> Result<(), String> {
    let Some(d) = declared.filter(|d| d.carry != Carry::Exact) else {
        return check_evo_apply(before, after, parent);
    };
    let at = before
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, tx)| tx.tx_type == qc_tx_type() && qc_slot(&tx.extra_payload) == Some(d.slot))
        .map(|(at, _)| at)
        .ok_or("the declared due commitment is not in the block")?;
    let mut carried = after.to_vec();
    if d.carry == Carry::Drop {
        if after.len() + 1 != before.len() {
            return Err("a declared drop of other than one transaction".into());
        }
        if after[..at] != before[..at] || after[at..] != before[at + 1..] {
            return Err("a declared drop that changes more than the declared commitment".into());
        }
        carried.insert(at, before[at].clone());
    } else {
        if after.len() != before.len() {
            return Err("a declared rewrite that adds or drops a transaction".into());
        }
        let tx = &after[at];
        if tx.tx_type != qc_tx_type() {
            return Err("the declared commitment rewritten into another transaction".into());
        }
        if d.carry == Carry::Rewrite && qc_slot(&tx.extra_payload) != Some(d.slot) {
            return Err("the declared commitment moved to another slot".into());
        }
        let id = tx.txid();
        let others = after.iter().enumerate().filter(|(i, _)| *i != at).map(|(_, t)| t);
        if others.chain(parent).any(|t| t.tx_type != 0 && t.txid() == id) {
            return Err("the rewritten commitment repeats a special transaction".into());
        }
        carried[at] = before[at].clone();
    }
    check_evo_apply(before, &carried, parent)
}

/// The plan's commitment transaction for `due`'s quorum.
fn slot_of(plan: &BlockPlan, due: &Due) -> Result<usize, Skip> {
    let want = (due.llmq_type.to_base(), due.quorum_index);
    plan.txs
        .iter()
        .position(|tx| tx.tx_type == qc_tx_type() && qc_slot(&tx.extra_payload) == Some(want))
        .ok_or(Skip("the due quorum has no commitment in the block"))
}

/// Puts `qc` in place of `due`'s commitment.
fn put(plan: &mut BlockPlan, cx: &QcCx<'_>, due: &Due, qc: &Qc) -> Result<(), Skip> {
    let at = slot_of(plan, due)?;
    plan.txs[at] = qc_tx(cx.height(), qc);
    Ok(())
}

/// `due`'s null commitment at the block's height.
fn null(cx: &QcCx<'_>, due: &Due) -> Qc {
    build_one(due, cx.height(), &Pick::Null, cx.keys).expect("a null builds for an enabled type")
}

/// A non-null commitment of `due` with no members read: every bit set, the harness's quorum key,
/// a vvec hash, and signatures that decode. Core's `Verify` refuses it only past the checks an
/// operator breaks first.
fn shell(cx: &QcCx<'_>, due: &Due) -> Qc {
    let mut qc = null(cx, due);
    qc.signers.fill(true);
    qc.valid_members.fill(true);
    qc.public_key = BlsPkBytes::from(cx.quorum_sk.public_key()).to_bytes();
    qc.vvec_hash = [7; 32];
    sign(&mut qc, cx.quorum_sk);
    qc.members_sig = qc.quorum_sig;
    qc
}

/// `quorumSig` over `qc`'s commitment hash with `sk`.
fn sign(qc: &mut Qc, sk: &BasicSk) {
    qc.quorum_sig =
        BlsSigBytes::from(sk.sign_with(&qc.commitment_hash(), BlsSigId::Basic)).to_bytes();
}

/// `due`'s commitment with every member valid and signing, built for `members`.
fn real(cx: &QcCx<'_>, due: &Due, members: &[Hash], vvec_hash: [u8; 32]) -> Result<Qc, Skip> {
    if members.is_empty() {
        return Err(Skip("no members"));
    }
    let size = params(due.llmq_type).map_or(0, |p| usize::from(p.size));
    let bits: Vec<bool> = (0..size).map(|i| i < members.len()).collect();
    let pick = Pick::Real(Real {
        valid_members: bits.clone(),
        signers: bits,
        quorum_sk: cx.quorum_sk,
        vvec_hash,
    });
    let due = Due {
        members: members.to_vec(),
        ..due.clone()
    };
    let txs = build_commitments(std::slice::from_ref(&due), cx.height(), &[pick], cx.keys)
        .map_err(|_| Skip("the builder refused"))?;
    Ok(read_qc_payload(&txs[0].extra_payload).expect("the builder's payload").1)
}

/// A real commitment whose `membersSig` the right signers made over another commitment's hash.
fn members_sig_elsewhere(cx: &QcCx<'_>, due: &Due) -> Result<Qc, Skip> {
    let mut qc = real(cx, due, &due.members, [7; 32])?;
    qc.members_sig = real(cx, due, &due.members, [8; 32])?.members_sig;
    Ok(qc)
}

/// A quorum index of a rotated type (2–23) that no commitment in `carried` names.
pub fn wrong_index(carried: &[i16], t: LlmqType, salt: u64) -> Option<i16> {
    let free: Vec<i16> =
        (2..i16::try_from(interval(t)).ok()?).filter(|i| !carried.contains(i)).collect();
    (!free.is_empty()).then(|| free[(salt % free.len() as u64) as usize])
}

/// A block whose header Core holds, on neither `parent`'s chain nor the model's active one.
fn offchain(cx: &QcCx<'_>) -> Option<Hash> {
    let w = cx.world;
    w.blocks
        .iter()
        .enumerate()
        .find(|(id, b)| {
            matches!(b.held, Held::Header | Held::Data)
                && !w.is_ancestor(*id, cx.parent)
                && !w.is_ancestor(*id, w.tip)
        })
        .map(|(_, b)| b.hash)
}

/// The quorum `due`'s base one DKG interval before its own, on `parent`'s chain.
fn previous_base(cx: &QcCx<'_>, due: &Due) -> Option<Hash> {
    let base = cx.world.blocks[cx.world.id(&due.quorum_hash)?].height;
    cx.hash_at(base.checked_sub(interval(due.llmq_type))?)
}

macro_rules! qc_op {
    (
        $name:literal,
        $reject:literal,
        $site:literal,
        $occurrence:literal,
        $carry:ident,
        $aim:ident,
        $apply:expr
    ) => {
        QcOp {
            name: $name,
            reject: $reject,
            site: $site,
            occurrence: $occurrence,
            carry: Carry::$carry,
            aim: Aim::$aim,
            apply: $apply,
        }
    };
}

/// §1.2's 18 commitment operators, then §1.3's 4 rotation operators.
pub const QC_OPS: &[QcOp] = &[
    qc_op!(
        "qc_missing",
        "bad-qc-missing",
        "llmq/blockprocessor.cpp:260",
        "blockprocessor.cpp:ProcessBlock#2:bad-qc-missing",
        Drop,
        Any,
        |plan, cx| {
            let at = slot_of(plan, cx.target()?)?;
            plan.txs.remove(at);
            Ok(())
        }
    ),
    qc_op!(
        "qc_not_allowed",
        "bad-qc-not-allowed",
        "llmq/blockprocessor.cpp:256",
        "blockprocessor.cpp:ProcessBlock#1:bad-qc-not-allowed",
        Exact,
        Any,
        |plan, cx| {
            let h = cx.height();
            let in_block: Vec<u8> = plan
                .txs
                .iter()
                .filter(|tx| tx.tx_type == qc_tx_type())
                .filter_map(|tx| qc_slot(&tx.extra_payload))
                .map(|(t, _)| t)
                .collect();
            let t = enabled_types()
                .into_iter()
                .filter(|t| !rotated(*t, h) && !in_block.contains(&t.to_base()))
                .find(|t| params(*t).is_some_and(|p| !mining_phase(&p, h)))
                .ok_or(Skip("every plain type is in its window"))?;
            let base = (h - 1) - (h - 1) % interval(t);
            let due = Due {
                llmq_type: t,
                quorum_hash: cx.hash_at(base).ok_or(Skip("no base"))?,
                quorum_index: 0,
                members: Vec::new(),
            };
            plan.txs.insert(1, qc_tx(h, &null(cx, &due)));
            Ok(())
        }
    ),
    qc_op!(
        "qc_remine_same_chain",
        "bad-qc-not-allowed",
        "llmq/blockprocessor.cpp:256",
        "blockprocessor.cpp:ProcessBlock#1:bad-qc-not-allowed",
        Exact,
        Any,
        |plan, cx| {
            let h = cx.height();
            let w = cx.world;
            let row = w
                .quorums
                .rows
                .iter()
                .filter(|r| !rotated(r.llmq_type, h) && w.is_ancestor(r.mined, cx.parent))
                .find(|r| {
                    params(r.llmq_type).is_some_and(|p| mining_phase(&p, h))
                        && r.base_height == h - h % interval(r.llmq_type)
                })
                .ok_or(Skip("no quorum of this window is mined"))?;
            let due = Due {
                llmq_type: row.llmq_type,
                quorum_hash: row.quorum_hash,
                quorum_index: 0,
                members: Vec::new(),
            };
            plan.txs.insert(1, qc_tx(h, &null(cx, &due)));
            Ok(())
        }
    ),
    qc_op!(
        "qc_previous_interval_base",
        "bad-qc-block",
        "llmq/blockprocessor.cpp:407",
        "blockprocessor.cpp:ProcessCommitment#2:bad-qc-block",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = null(cx, due);
            qc.quorum_hash = previous_base(cx, due).ok_or(Skip("no previous base"))?;
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_payload_height",
        "bad-qc-height",
        "llmq/commitment.cpp:278",
        "commitment.cpp:CheckLLMQCommitment#4:bad-qc-height",
        Rewrite,
        Any,
        |plan, cx| {
            let at = slot_of(plan, cx.target()?)?;
            let height = cx.height() + 1 + (cx.salt % 2) as u32;
            plan.txs[at].extra_payload[2..6].copy_from_slice(&height.to_le_bytes());
            Ok(())
        }
    ),
    qc_op!(
        "qc_quorum_hash_unknown",
        "bad-qc-quorum-hash",
        "llmq/commitment.cpp:284",
        "commitment.cpp:CheckLLMQCommitment#5:bad-qc-quorum-hash",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = null(cx, due);
            if cx.world.id(&UNKNOWN_HASH).is_some() {
                return Err(Skip("the unknown hash is a block"));
            }
            qc.quorum_hash = UNKNOWN_HASH;
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_quorum_hash_offchain",
        "bad-qc-quorum-hash",
        "llmq/commitment.cpp:289",
        "commitment.cpp:CheckLLMQCommitment#6:bad-qc-quorum-hash",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = null(cx, due);
            qc.quorum_hash = offchain(cx).ok_or(Skip("no fork block"))?;
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_quorum_hash_not_base",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let parent = &cx.world.blocks[cx.parent];
            if parent.height < 500
                || i64::from(parent.height % interval(due.llmq_type)) == i64::from(due.quorum_index)
            {
                return Err(Skip("the parent is a base"));
            }
            let mut qc = shell(cx, due);
            qc.quorum_hash = parent.hash;
            sign(&mut qc, cx.quorum_sk);
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_invalid_null",
        "bad-qc-invalid-null",
        "llmq/commitment.cpp:296",
        "commitment.cpp:CheckLLMQCommitment#7:bad-qc-invalid-null",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = null(cx, due);
            if cx.salt % 2 == 0 {
                qc.signers.push(false);
            } else {
                qc.valid_members.pop();
            }
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_members_sig",
        "bad-qc-invalid",
        "llmq/blockprocessor.cpp:293",
        "blockprocessor.cpp:ProcessBlock#4:bad-qc-invalid",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            put(plan, cx, due, &members_sig_elsewhere(cx, due)?)
        }
    ),
    qc_op!(
        "qc_quorum_sig",
        "bad-qc-invalid",
        "llmq/blockprocessor.cpp:293",
        "blockprocessor.cpp:ProcessBlock#4:bad-qc-invalid",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = real(cx, due, &due.members, [7; 32])?;
            sign(&mut qc, cx.other_sk);
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_signers_size",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = shell(cx, due);
            qc.signers.push(false);
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_too_few_signers",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        Rewrite,
        Plain,
        |plan, cx| {
            let due = cx.plain()?;
            let mut qc = shell(cx, due);
            let bits = if cx.salt % 2 == 0 {
                &mut qc.signers
            } else {
                &mut qc.valid_members
            };
            bits.iter_mut().skip(1).for_each(|b| *b = false);
            sign(&mut qc, cx.quorum_sk);
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_tx_version",
        "bad-qc-version",
        "llmq/commitment.cpp:272",
        "commitment.cpp:CheckLLMQCommitment#3:bad-qc-version",
        Rewrite,
        Any,
        |plan, cx| {
            let at = slot_of(plan, cx.target()?)?;
            let version: u16 = if cx.salt % 2 == 0 {
                0
            } else {
                2
            };
            plan.txs[at].extra_payload[..2].copy_from_slice(&version.to_le_bytes());
            Ok(())
        }
    ),
    qc_op!(
        "qc_commitment_version",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        Rewrite,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let mut qc = shell(cx, due);
            if qc.version == 4 && due.quorum_index != 0 {
                return Err(Skip("version 3 names no quorum index"));
            }
            // Rotated ↔ non-rotated, under the basic scheme: 4 ↔ 3.
            qc.version = if qc.version == 4 {
                3
            } else {
                4
            };
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "qc_commitment_type",
        "bad-qc-commitment-type",
        "llmq/commitment.cpp:254",
        "commitment.cpp:CheckLLMQCommitment#2:bad-qc-commitment-type",
        RewriteSlot,
        Any,
        |plan, cx| {
            let due = cx.target()?;
            let at = slot_of(plan, due)?;
            let mut qc = null(cx, due);
            qc.llmq_type = UNDEFINED_TYPE;
            plan.txs[at] = qc_tx(cx.height(), &qc);
            Ok(())
        }
    ),
    qc_op!(
        "qc_payload",
        "bad-qc-payload",
        "llmq/commitment.cpp:246",
        "commitment.cpp:CheckLLMQCommitment#1:bad-qc-payload",
        Rewrite,
        Any,
        |plan, cx| {
            let at = slot_of(plan, cx.target()?)?;
            plan.txs[at].extra_payload.pop();
            Ok(())
        }
    ),
    qc_op!(
        "cbtx_quorummerkleroot",
        "bad-cbtx-quorummerkleroot",
        "evo/specialtxman.cpp:1044",
        "specialtxman.cpp:ProcessSpecialTxsInBlock#5:bad-cbtx-quorummerkleroot",
        Exact,
        Any,
        |plan, _| { flip_cbtx(plan, CBTX_QUORUM_ROOT) }
    ),
    qc_op!(
        "rot_wrong_quorum_index",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        RewriteSlot,
        Rotated,
        |plan, cx| {
            let due = cx.rotated()?;
            let carried: Vec<i16> = plan
                .txs
                .iter()
                .filter(|tx| tx.tx_type == qc_tx_type())
                .filter_map(|tx| qc_slot(&tx.extra_payload))
                .filter(|(t, _)| *t == due.llmq_type.to_base())
                .map(|(_, i)| i)
                .collect();
            let at = slot_of(plan, due)?;
            let mut qc = shell(cx, due);
            qc.quorum_index =
                wrong_index(&carried, due.llmq_type, cx.salt).ok_or(Skip("no free index"))?;
            plan.txs[at] = qc_tx(cx.height(), &qc);
            Ok(())
        }
    ),
    qc_op!(
        "rot_members_from_old_cycle",
        "bad-qc-invalid",
        "llmq/blockprocessor.cpp:293",
        "blockprocessor.cpp:ProcessBlock#4:bad-qc-invalid",
        Rewrite,
        Rotated,
        |plan, cx| {
            let due = cx.rotated()?;
            let w = cx.world;
            let base = w.blocks[w.id(&due.quorum_hash).ok_or(Skip("no base"))?].height;
            let old = w
                .quorums
                .rows
                .iter()
                .find(|r| {
                    r.llmq_type == due.llmq_type
                        && r.quorum_index == due.quorum_index
                        && r.base_height + interval(due.llmq_type) == base
                        && w.is_ancestor(r.mined, cx.parent)
                })
                .and_then(|r| r.members.as_ref())
                .filter(|m| !due.members.is_empty() && !m.iter().all(|x| due.members.contains(x)))
                .ok_or(Skip("no other members of the previous cycle"))?;
            put(plan, cx, due, &real(cx, due, old, [7; 32])?)
        }
    ),
    qc_op!(
        "rot_signer_bit_false",
        "bad-qc-invalid",
        "llmq/commitment.cpp:304",
        "commitment.cpp:CheckLLMQCommitment#8:bad-qc-invalid",
        Rewrite,
        Rotated,
        |plan, cx| {
            let due = cx.rotated()?;
            let mut qc = shell(cx, due);
            let bits = if cx.salt % 2 == 0 {
                &mut qc.signers
            } else {
                &mut qc.valid_members
            };
            let at = (cx.salt / 2) as usize % bits.len();
            bits[at] = false;
            sign(&mut qc, cx.quorum_sk);
            put(plan, cx, due, &qc)
        }
    ),
    qc_op!(
        "rot_cycle_base_fail_late",
        "bad-cbtx-mnmerkleroot",
        "evo/specialtxman.cpp:1029",
        "specialtxman.cpp:ProcessSpecialTxsInBlock#4:bad-cbtx-mnmerkleroot",
        Exact,
        Any,
        |plan, cx| {
            if cx.height() % interval(LlmqType::LlmqTestDip0024) != 0 {
                return Err(Skip("not a cycle base"));
            }
            flip_cbtx(plan, CBTX_MN_ROOT)
        }
    ),
];

/// Flips a bit of the coinbase's `CbTx` payload at `at` (a merkle root: any value decodes).
fn flip_cbtx(plan: &mut BlockPlan, at: usize) -> Result<(), Skip> {
    let payload = &mut plan.txs.first_mut().ok_or(Skip("no coinbase"))?.extra_payload;
    let byte = payload.get_mut(at).ok_or(Skip("no CbTx root"))?;
    *byte ^= 1;
    Ok(())
}

/// The commitment a QFCOMMIT operator starts from: the target's, every member valid and signing.
fn good(cx: &QcCx<'_>) -> Result<(Due, Qc), Skip> {
    let due = cx.plain()?.clone();
    let qc = real(cx, &due, &due.members, [7; 32])?;
    Ok((due, qc))
}

macro_rules! qf_op {
    ($name:literal, $class:literal, $site:literal, $build:expr) => {
        QfOp {
            name: $name,
            class: $class,
            site: $site,
            build: $build,
        }
    };
}

/// §1.2's 9 QFCOMMIT operators, classes 2–10 (`CQuorumBlockProcessor::ProcessMessage`).
pub const QF_OPS: &[QfOp] = &[
    qf_op!("qfcommit_null", "null", "llmq/blockprocessor.cpp:136", |cx| Ok(null(cx, cx.plain()?))),
    qf_op!("qfcommit_unknown_type", "unknown-type", "llmq/blockprocessor.cpp:143", |cx| {
        let mut qc = good(cx)?.1;
        qc.llmq_type = UNDEFINED_TYPE;
        Ok(qc)
    }),
    qf_op!("qfcommit_unknown_block", "unknown-block", "llmq/blockprocessor.cpp:157", |cx| {
        let mut qc = good(cx)?.1;
        qc.quorum_hash = UNKNOWN_HASH;
        Ok(qc)
    }),
    qf_op!("qfcommit_offchain", "not-active", "llmq/blockprocessor.cpp:164", |cx| {
        let mut qc = good(cx)?.1;
        qc.quorum_hash = offchain(cx).ok_or(Skip("no fork block"))?;
        Ok(qc)
    }),
    qf_op!("qfcommit_not_first_block", "not-first-block", "llmq/blockprocessor.cpp:170", |cx| {
        let (due, mut qc) = good(cx)?;
        let tip = &cx.world.blocks[cx.parent];
        if tip.height % interval(due.llmq_type) == 0 {
            return Err(Skip("the tip is a base"));
        }
        qc.quorum_hash = tip.hash;
        Ok(qc)
    }),
    qf_op!("qfcommit_too_old", "too-old", "llmq/blockprocessor.cpp:177", |cx| {
        let (due, mut qc) = good(cx)?;
        let base = cx.world.blocks[cx.world.id(&due.quorum_hash).ok_or(Skip("no base"))?].height;
        let old = base.checked_sub(2 * interval(due.llmq_type)).ok_or(Skip("no old base"))?;
        qc.quorum_hash = cx.hash_at(old).ok_or(Skip("no old base"))?;
        Ok(qc)
    }),
    qf_op!("qfcommit_mined", "mined", "llmq/blockprocessor.cpp:185", |cx| {
        let h = cx.height();
        let w = cx.world;
        let row = w
            .quorums
            .rows
            .iter()
            .filter(|r| !rotated(r.llmq_type, h) && w.is_ancestor(r.mined, cx.parent))
            .find(|r| r.base_height == h - h % interval(r.llmq_type))
            .ok_or(Skip("no quorum of this interval is mined"))?;
        let due = Due {
            llmq_type: row.llmq_type,
            quorum_hash: row.quorum_hash,
            quorum_index: 0,
            members: Vec::new(),
        };
        Ok(shell(cx, &due))
    }),
    qf_op!("qfcommit_existing_pool_entry", "pool-entry", "llmq/blockprocessor.cpp:199", |cx| {
        cx.delivered.cloned().ok_or(Skip("nothing delivered"))
    }),
    qf_op!("qfcommit_bad_sig", "invalid", "llmq/blockprocessor.cpp:207", |cx| {
        members_sig_elsewhere(cx, cx.plain()?)
    }),
];

/// The PoSe op's commitment (`evo.qc.pose_partial_valid`, §1.1's PoSe rows): the target's, every
/// member valid and signing but `member`, whose `validMembers` bit is false. Core punishes it
/// `CalcPenalty(66)` (specialtxman.cpp:322; deterministicmns.cpp:285): two in a few blocks ban.
pub fn pose_commitment(cx: &QcCx<'_>, member: &Hash) -> Result<Qc, Skip> {
    let due = cx.plain()?;
    let at = due.members.iter().position(|m| m == member).ok_or(Skip("not a member"))?;
    let pick =
        pose_punish(due, at, cx.quorum_sk, [7; 32]).map_err(|_| Skip("no partial valid set"))?;
    let txs =
        build_commitments(std::slice::from_ref(due), cx.height(), &[Pick::Real(pick)], cx.keys)
            .map_err(|_| Skip("the builder refused"))?;
    Ok(read_qc_payload(&txs[0].extra_payload).expect("the builder's payload").1)
}

/// A member of both plain dues `a` and `b`: two PoSe commitments in one block ban it.
pub fn common_member(a: &Due, b: &Due) -> Option<Hash> {
    a.members.iter().find(|m| b.members.contains(m)).copied()
}

/// The census profile a row counts on (§1.2: S3; §1.3: S4; §1.1's PoSe rows: S3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    S3,
    S4,
}

/// §1.2's and §1.3's named rows and §1.1's PoSe rows.
const NAMED_ROWS: &[(&str, Profile)] = &[
    ("evo.qc.null_in_window", Profile::S3),
    ("evo.qc.real_mined", Profile::S3),
    ("evo.qc.real_via_qfcommit_template", Profile::S3),
    ("evo.qc.pose_partial_valid", Profile::S3),
    ("evo.qc.reorg_remine", Profile::S3),
    ("evo.qc.fail_after_process", Profile::S3),
    ("evo.mask.mineable_after_rollback", Profile::S3),
    ("evo.pose.punish", Profile::S3),
    ("evo.pose.ban", Profile::S3),
    ("evo.pose.decay", Profile::S3),
    ("evo.rot.cycle_base_connect", Profile::S4),
    ("evo.rot.cycle_base_proposal", Profile::S4),
    ("evo.rot.cycle_base_fail_late", Profile::S4),
    ("evo.rot.quarter_reuse_c1", Profile::S4),
    ("evo.rot.quarter_reuse_c2", Profile::S4),
    ("evo.rot.reorg_across_base", Profile::S4),
    ("evo.rot.qc_index0", Profile::S4),
    ("evo.rot.qc_index1", Profile::S4),
];

/// §1.2's QFCOMMIT classes 2–11, each as the shim names it and as its census row
/// `evo.qfcommit.<row>` does (L3's RULING-2): classes 2–10 are the QFCOMMIT operators', and 11,
/// `added`, is a valid solicited commitment's.
pub const QF_CLASS_ROWS: &[(&str, &str)] = &[
    ("null", "null"),
    ("unknown-type", "unknown_type"),
    ("unknown-block", "unknown_block"),
    ("not-active", "not_on_active_chain"),
    ("not-first-block", "not_first_block"),
    ("too-old", "too_old"),
    ("mined", "already_mined"),
    ("pool-entry", "existing_pool_entry"),
    ("invalid", "invalid"),
    ("added", "added"),
];

/// 5d's census rows: the named rows; each block operator's census occurrence, the key the
/// census credits its reject under (MGR DEC-3112), once per profile (a rotation operator's on
/// S4, every other's on S3); and one `evo.qfcommit.<row>` per QFCOMMIT class 2–11.
pub fn census_rows() -> Vec<(String, Profile)> {
    let named = NAMED_ROWS.iter().map(|(r, p)| ((*r).to_owned(), *p));
    let mut rejects: Vec<(String, Profile)> = Vec::new();
    for op in QC_OPS {
        let profile = if op.name.starts_with("rot_") {
            Profile::S4
        } else {
            Profile::S3
        };
        let row = (op.occurrence.to_owned(), profile);
        if !rejects.contains(&row) {
            rejects.push(row);
        }
    }
    let qf = QF_CLASS_ROWS.iter().map(|(_, row)| (format!("evo.qfcommit.{row}"), Profile::S3));
    named.chain(rejects).chain(qf).collect()
}

pub mod bank;

#[cfg(test)]
mod tests;
