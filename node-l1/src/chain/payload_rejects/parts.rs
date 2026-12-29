//! The rejects of a block's evo parts beside its ProTxs and asset locks (PLAN M5 exit 4): the
//! coinbase payload's version, its quorum commitments, and any transaction's type and version.
//!
//! The commitments' first tip is S3's one block below LLMQ_TEST's mining window, with a header
//! beside the chain; the others are in LLMQ_TEST_DIP0024's, before and after the first of its two
//! quorums is mined. A block here has one commitment signature that does not verify at most.

use dash_params::LlmqType;
use dash_pkc::bls::{BlsSigBytes, BlsSigId};

use super::super::protx::{operator_of, operator_sk};
use super::super::quorum::ops::bank::qc_keys;
use super::super::quorum::{
    Qc, Real, build_one, params, qc_slot, qc_tx, qc_tx_type, read_qc_payload,
};
use super::list::spend_pool;
use super::*;

/// [`Cx::added`] on [`Tip::S3Window`]: the hash of a header both sides hold off the active chain.
const SIDE: usize = 0;
/// A type Core has no transaction for (`CTransaction`'s `TRANSACTION_*`).
const NO_TYPE: u16 = 99;
/// The vvec hashes of the commitments here: any but null.
const VVEC_HASH: [u8; 32] = [0x33; 32];
const OTHER_VVEC_HASH: [u8; 32] = [0x34; 32];

cases! {
    /// The coinbase payload's version, written with the fields that version has. The later checks
    /// give the same reject, so [`low`] has the cases of the two that V24's hides.
    COINBASE Coinbase:
    Coinbase S3 {
        "cbtx_version_five" "cbtx.cpp:CheckCbTx#1:bad-cbtx-version" |d| d.version = 5;
    }
}

cases! {
    /// The commitments' rejects, and those of a transaction's type and version.
    CASES One:
    Spend S3 {
        "tx_type_unknown" "validation.cpp:ContextualCheckTransaction#1:bad-txns-type"
            |cx| retyped(cx, |tx| (tx.version, tx.tx_type) = (3, NO_TYPE));
        "tx_type_below_version_three" "validation.cpp:ContextualCheckTransaction#3:bad-txns-type"
            |cx| retyped(cx, |tx| tx.tx_type = TxType::ProviderRegister.to_base());
        "tx_version_negative" "validation.cpp:ContextualCheckTransaction#4:bad-txns-version"
            |cx| retyped(cx, |tx| tx.version = -1);
    }
    Commitment S3Window {
        "qc_quorum_sig" "blockprocessor.cpp:ProcessBlock#4:bad-qc-invalid"
            |cx| { let qc = real(cx, &due(cx)?)?; Ok(qc_tx(cx.b.height, &resigned(qc))) };
        "qc_quorum_hash_side_chain" "commitment.cpp:CheckLLMQCommitment#6:bad-qc-quorum-hash"
            |cx| { let side = cx.added_hash(SIDE)?; null(cx, |qc| qc.quorum_hash = side) };
        "qc_index_past_tip" "blockprocessor.cpp:ProcessCommitment#1:bad-qc-block"
            |cx| null(cx, |qc| indexed(qc, 23));
        "qc_index_below_genesis" "blockprocessor.cpp:ProcessCommitment#1:bad-qc-block"
            |cx| null(cx, |qc| indexed(qc, i16::MIN));
    }
    Commitment S3Rotated {
        "qc_mined_before" "blockprocessor.cpp:ProcessCommitment#4:bad-qc-dup" mined_again;
    }
}

cases! {
    /// Two commitments of one block, each valid without the other.
    PAIRS Pair:
    Commitment S3Window {
        "pair_qc_one_type" "blockprocessor.cpp:GetCommitmentsFromBlock#3:bad-qc-dup"
            |cx| Ok([null(cx, |_| {})?, qc_tx(cx.b.height, &real(cx, &due(cx)?)?)]);
    }
    Commitment S3Rotation {
        "pair_qc_one_quorum" "blockprocessor.cpp:ProcessBlock#3:bad-qc-dup"
            |cx| Ok([rotated(cx, 0, VVEC_HASH)?, rotated(cx, 0, OTHER_VVEC_HASH)?]);
    }
}

/// The builder's transactions with no defect on `tip`, for the cases here.
pub(super) fn shapes(builder: Builder, tip: Tip) -> &'static [Shape] {
    match (tip, builder) {
        (Tip::S3, Builder::Spend | Builder::Coinbase) => &[("pool coin", spend_pool, None)],
        (Tip::S3Window, Builder::Commitment) => &[
            ("null", |cx| null(cx, |_| {}), None),
            ("real", |cx| Ok(qc_tx(cx.b.height, &real(cx, &due(cx)?)?)), None),
        ],
        (Tip::S3Rotated, Builder::Commitment) => {
            &[("the other quorum", |cx| rotated(cx, 1, VVEC_HASH), None)]
        }
        _ => &[],
    }
}

impl Session {
    /// Extends the chain to one block below LLMQ_TEST's mining window, then gives both sides a
    /// header beside the tip's parent, which has less work than the tip.
    pub(super) fn window_tip(&mut self) -> Result<(), String> {
        self.extend_to_window(LlmqType::LlmqTest)?;
        let w = &self.world;
        let beside = w.blocks[w.tip].parent.ok_or("a tip without a parent")?;
        let block = &w.blocks[beside];
        let bytes = &block.built.as_ref().ok_or("a block not built")?.bytes;
        let mut plan = BlockPlan::from_block(bytes)?;
        plan.time += 1;
        let side = plan.build();
        let op = ChainOp::Header(side.header);
        let step = self.step(&op)?;
        let class = step.class(&op);
        if class != ReplyClass::Ok || step.post.index == self.post.index {
            return Err(format!("the header beside the chain is not stored: {class:?}"));
        }
        self.added = vec![side.hash];
        Ok(())
    }

    /// Extends the chain to one block below `llmq_type`'s mining window in the next block's cycle.
    pub(super) fn extend_to_window(&mut self, llmq_type: LlmqType) -> Result<(), String> {
        let p = params(llmq_type).ok_or("an unknown quorum type")?;
        let next = self.next_height();
        let cycle = next - next % u32::from(p.dkg_interval);
        self.extend_to(cycle + u32::from(p.dkg_mining_window_start) - 1)
    }

    /// Extends the chain by a block that mines the first LLMQ_TEST_DIP0024 quorum of the cycle.
    pub(super) fn rotated_tip(&mut self) -> Result<(), String> {
        let qc = self.built(|cx| rotated(cx, 0, VVEC_HASH))?;
        self.extend(&[qc])
    }
}

/// A pool coin's spend after `edit`, its signature the one from before.
fn retyped(cx: &mut Cx<'_>, edit: impl FnOnce(&mut TxPlan)) -> Result<TxPlan, String> {
    let mut tx = spend_pool(cx)?;
    if cx.purpose != Purpose::MempoolControl {
        edit(&mut tx);
    }
    Ok(tx)
}

/// The LLMQ_TEST quorum the block must carry a commitment for.
pub(super) fn due(cx: &Cx<'_>) -> Result<Due, String> {
    let due = cx.due.iter().find(|d| d.llmq_type == LlmqType::LlmqTest);
    due.cloned().ok_or_else(|| "no LLMQ_TEST quorum is due".into())
}

/// The null commitment of [`due`] after `edit`.
fn null(cx: &Cx<'_>, edit: impl FnOnce(&mut Qc)) -> Result<TxPlan, String> {
    let mut qc =
        build_one(&due(cx)?, cx.b.height, &Pick::Null, &NoKeys).map_err(|e| e.to_string())?;
    edit(&mut qc);
    Ok(qc_tx(cx.b.height, &qc))
}

/// `qc` at the version that writes a quorum index, with `index`.
fn indexed(qc: &mut Qc, index: i16) {
    (qc.version, qc.quorum_index) = (4, index);
}

/// The commitment of `due` that all its members signed, its quorum's key [`qc_keys`]' first.
pub(super) fn real(cx: &Cx<'_>, due: &Due) -> Result<Qc, String> {
    real_with(cx, due, VVEC_HASH)
}

fn real_with(cx: &Cx<'_>, due: &Due, vvec_hash: [u8; 32]) -> Result<Qc, String> {
    let size = usize::from(params(due.llmq_type).ok_or("an unknown quorum type")?.size);
    if due.members.len() != size {
        return Err(format!("{} members of {size}", due.members.len()));
    }
    let pick = Pick::Real(Real {
        valid_members: vec![true; size],
        signers: vec![true; size],
        quorum_sk: &qc_keys().0,
        vvec_hash,
    });
    build_one(due, cx.b.height, &pick, cx).map_err(|e| e.to_string())
}

/// [`real`]'s commitment for the LLMQ_TEST_DIP0024 quorum of `index`, with `vvec_hash`.
fn rotated(cx: &Cx<'_>, index: i16, vvec_hash: [u8; 32]) -> Result<TxPlan, String> {
    let at = |d: &&Due| d.llmq_type == LlmqType::LlmqTestDip0024 && d.quorum_index == index;
    let due = cx.due.iter().find(at).ok_or_else(|| format!("rotated quorum {index} is not due"))?;
    Ok(qc_tx(cx.b.height, &real_with(cx, due, vvec_hash)?))
}

/// The commitment [`Tip::S3Rotated`] mined, for the next block.
fn mined_again(cx: &mut Cx<'_>) -> Result<TxPlan, String> {
    let bytes = &cx.b.w.blocks[cx.b.parent].built.as_ref().ok_or("a block not built")?.bytes;
    let slot = Some((LlmqType::LlmqTestDip0024.to_base(), 0));
    let txs = BlockPlan::from_block(bytes)?.txs;
    let tx = txs.iter().find(|tx| tx.tx_type == qc_tx_type() && qc_slot(&tx.extra_payload) == slot);
    let (_, qc) =
        tx.and_then(|tx| read_qc_payload(&tx.extra_payload)).ok_or("no commitment mined")?;
    Ok(qc_tx(cx.b.height, &qc))
}

/// `qc` with its quorum signature by another key.
fn resigned(mut qc: Qc) -> Qc {
    let sig = qc_keys().1.sign_with(&qc.commitment_hash(), BlsSigId::Basic);
    qc.quorum_sig = BlsSigBytes::from(sig).to_bytes();
    qc
}

/// The operator keys of the image's masternodes and of the sessions'.
impl OperatorKeys for Cx<'_> {
    fn operator_sk(&self, pro_tx_hash: &Hash) -> Option<&BasicSk> {
        if let Some(mn) = self.image_key(pro_tx_hash) {
            return Some(&mn.operator_sk);
        }
        operator_of(self.at.list.get(&(*pro_tx_hash).into())?).map(operator_sk)
    }
}
