//! The coinbase ChainLock family (DESIGN-O2b-5 §1.7): the best ChainLock a generated block's
//! CbTx carries, the locks the input signs for its `CL_RECORD`s, the family's operators
//! ([`ops`]) and its named rows ([`Rows`]).
//!
//! A generated block's CbTx carries what Core's `CalcCbTxBestChainlock` (node/miner.cpp:117-173
//! at the oracle pin) would write there knowing the locks the input knows ([`best_for`]): the
//! newest of Core's best lock, as the model follows it, and the locks the input signed, on the
//! block's chain, where it is at least as new as the parent's; else the parent's, one block older.
//! Every lock is signed with the quorum the signing-quorum helper picks for the ChainLock type
//! and request id (§5.0).

pub mod ops;
#[cfg(test)]
mod tests;

use dash_consensus::Block;
use dash_consensus::primitives::decode_block;
use dash_evo::locks::chainlock_request_id;
use dash_oracle_sys::ChainOp;
use dash_params::LlmqType;

use super::build::{BlockPlan, subsidy_at};
use super::evo;
use super::generate::{Planned, What, fee_total};
use super::quorum::SignSite;
use super::world::World;

/// `llmqTypeChainLocks` on regtest.
pub fn cl_type() -> LlmqType {
    super::build::regtest().consensus.llmq_type_chain_locks
}

/// A CbTx best ChainLock: its `bestCLHeightDiff` and signature.
pub type CbCl = (u64, [u8; 96]);

/// The ChainLock signature over `hash` at `height` that Core verifies on the chain ending at `tip`
/// (`SelectQuorumForSigning` from `tip`'s ancestor `SIGN_HEIGHT_OFFSET` below `height`): `None`
/// where the chain has no such quorum or the model has no sk for it.
pub fn sign_at(w: &World, tip: usize, height: u32, hash: &[u8; 32]) -> Option<[u8; 96]> {
    let h = i32::try_from(height).ok()?;
    let request = chainlock_request_id(h);
    let row = w.quorums.signing_quorum(w, tip, cl_type(), &request, h, SignSite::ChainLock)?;
    w.quorums.sign(row, &request, hash).map(|s| *s.as_bytes())
}

/// The ChainLock on block `id`, as its own chain verifies it.
pub fn sign(w: &World, id: usize) -> Option<[u8; 96]> {
    let b = &w.blocks[id];
    sign_at(w, id, b.height, &b.hash)
}

/// `block`'s CbTx best ChainLock: `None` for the null one, or for a coinbase without a CbTx.
pub fn block_cl(block: &Block) -> Option<CbCl> {
    let c = evo::block_cbtx(block)?;
    let diff = c.best_cl_height_diff()?;
    let sig = *c.best_cl_signature()?.as_bytes();
    (sig != [0; 96]).then_some((diff, sig))
}

/// [`block_cl`] of the model's block `id` with the height its lock names; `None` for a block
/// without bytes (genesis) or without a lock.
pub fn cl_of(w: &World, id: usize) -> Option<(u32, CbCl)> {
    let b = &w.blocks[id];
    let block = decode_block(&mut &b.built.as_ref()?.bytes[..]).ok()?.into_value();
    let cl = block_cl(&block)?;
    let height = u64::from(b.height).checked_sub(cl.0 + 1)?;
    Some((u32::try_from(height).ok()?, cl))
}

/// Core's best ChainLock (`GetBestChainLock`, which the CbTx check reads), where the model knows
/// its block: the model's best lock when it is at the best recorded height.
pub fn cores_best(w: &World) -> Option<usize> {
    w.best_cl.filter(|&b| i64::from(w.blocks[b].height) == i64::from(w.cl_height))
}

/// `CalcCbTxBestChainlock` for a block on `parent` whose CbTx would carry `carried` (the parent's
/// lock, one block older), `signed` the blocks the input signed a lock for: the newest of those
/// and Core's best on `parent`'s chain, signed, unless it is older than `carried`
/// (node/miner.cpp:132-157 at the oracle pin; with no `carried`, the previous-null branch at
/// :158-172); `carried` where there is none, or where its quorum has no sk.
pub fn best_for(
    w: &World,
    signed: impl IntoIterator<Item = usize>,
    parent: usize,
    carried: Option<CbCl>,
) -> Option<CbCl> {
    let top = w.blocks[parent].height;
    let newest = cores_best(w)
        .into_iter()
        .chain(signed)
        .filter(|&id| w.is_ancestor(id, parent))
        .max_by_key(|&id| w.blocks[id].height);
    let Some(id) = newest else {
        return carried;
    };
    let height = w.blocks[id].height;
    let carried_height = carried.map(|(diff, _)| u64::from(top).saturating_sub(diff));
    if carried_height.is_some_and(|c| u64::from(height) < c) {
        return carried;
    }
    sign(w, id).map_or(carried, |sig| Some((u64::from(top - height), sig)))
}

/// The coinbase value rows' height rule (DESIGN-O2b-5 §1.1, R2): a generated block in the old
/// budget window (heights 1000-1499 with `h % 50 < 10`) pays its miner this much over the reward,
/// which Core accepts while it is not synced (`NoCheck`: evo/chainhelper.cpp:47-49,
/// masternode/payments.cpp:279-287); every other block pays exactly the reward.
pub const BUDGET_OVERPAY: i64 = 1_000;

/// Where `height` sits in regtest's old budget schedule (Core's `nBudgetPaymentsStartBlock`,
/// `nBudgetPaymentsCycleBlocks`, `nBudgetPaymentsWindowBlocks` and `nSuperblockStartBlock`):
/// `Some(true)` in a payments window, `Some(false)` at another budget height, `None` outside the
/// budget heights.
pub fn budget_window(height: u32) -> Option<bool> {
    let c = &super::build::regtest().consensus;
    let budget = c.budget_payments_start_block.to_u32()..c.superblock_start.0.to_u32();
    let cycle = u32::try_from(c.budget_payments_cycle_blocks).ok()?;
    let window = u32::try_from(c.budget_payments_window_blocks).ok()?;
    budget.contains(&height).then(|| height % cycle < window)
}

/// What a generated block at `height` pays over the reward ([`BUDGET_OVERPAY`] in the window).
pub fn overpay(height: u32) -> i64 {
    if budget_window(height) == Some(true) {
        BUDGET_OVERPAY
    } else {
        0
    }
}

/// The CbTx CL valid-op rows (§1.7), each a block Core accepted, by the path Core's
/// `CheckCbTxBestChainlock` takes for it.
pub const CARRY: &str = "evo.cbcl.carry";
pub const NEWER: &str = "evo.cbcl.newer";
pub const EQUAL_BEST: &str = "evo.cbcl.equal_best";
pub const OUTDATED_BEST: &str = "evo.cbcl.outdated_best";
pub const REORG_ACROSS: &str = "evo.cbcl.reorg_across";
pub const RESTART_COLD_CACHE: &str = "evo.cbcl.restart_cold_cache";
/// The coinbase value rows (§1.1).
pub const BUDGET_OVERPAY_ACCEPTED: &str = "evo.cb.budget_window_overpay_accepted";
pub const BUDGET_EXACT_REWARD: &str = "evo.cb.budget_exact_reward";

/// The named rows of the coinbase ChainLock family and the coinbase value rows, in the order
/// the census table lists them.
pub const NAMED_ROWS: [&str; 8] = [
    CARRY,
    NEWER,
    EQUAL_BEST,
    OUTDATED_BEST,
    REORG_ACROSS,
    RESTART_COLD_CACHE,
    BUDGET_OVERPAY_ACCEPTED,
    BUDGET_EXACT_REWARD,
];

/// What the run loop tracks for the family's rows on an evo schedule ([`Rows::see`]).
#[derive(Debug, Default)]
pub struct Rows {
    /// A restart loaded the chain and no block has connected since: the CbTx check's cache is
    /// cold (D35 resets it).
    cold: bool,
    /// The tip after the last step the family saw (the image's tip before the first).
    tip: Option<usize>,
}

impl Rows {
    /// The rows `p`'s step reached, read with the world as the step left it, each only where
    /// `both` sides accepted the step (MGR DEC-3112, DEC-3126): a block's CbTx lock and coinbase
    /// value rows, and a move of the tip that disconnected a block whose CbTx carried a newer lock
    /// than its parent's. The first block after a restart reads the cold cache unless Core's check
    /// takes its equal-best path, which returns before the cache read (evo/specialtxman.cpp:176-184
    /// at the oracle pin). A restart that loses blocks is not a reorg.
    pub fn see(&mut self, w: &World, p: &Planned, both: bool, rows: &mut Vec<&'static str>) {
        let old = self.tip.replace(w.tip).unwrap_or(w.image_tip);
        if let ChainOp::Restart(_) = p.op {
            self.cold = both;
        }
        if !both {
            return;
        }
        if let (ChainOp::Block(_), &What::Block(id)) = (&p.op, &p.what) {
            let row = cl_row(w, id);
            if std::mem::take(&mut self.cold) && cl_of(w, id).is_some() && row != Some(EQUAL_BEST) {
                rows.push(RESTART_COLD_CACHE);
            }
            rows.extend(row);
            rows.extend(value_row(w, id));
        }
        if !matches!(p.op, ChainOp::Restart(_)) && reorged_across(w, old) {
            rows.push(REORG_ACROSS);
        }
    }
}

/// Whether the move of the tip from `old` disconnected a block whose CbTx carried a newer lock
/// than its parent's.
fn reorged_across(w: &World, old: usize) -> bool {
    let newer = |id: usize| {
        let parent = w.blocks[id].parent?;
        let (h, _) = cl_of(w, id)?;
        Some(cl_of(w, parent).is_none_or(|(ph, _)| h > ph))
    };
    !w.is_ancestor(old, w.tip)
        && w.ancestry(old)
            .take_while(|&id| !w.is_ancestor(id, w.tip))
            .any(|id| newer(id) == Some(true))
}

/// The CbTx CL row of accepted block `id`: the path Core's check takes for its lock against
/// Core's best (the model's, after the block) and the parent's lock.
fn cl_row(w: &World, id: usize) -> Option<&'static str> {
    let parent = w.blocks[id].parent?;
    let (height, cl) = cl_of(w, id)?;
    let recorded = |b: usize| w.evo.as_ref().and_then(|e| e.signed_lock(b));
    if let Some(best) = cores_best(w)
        && w.blocks[best].height == height
        && w.is_ancestor(best, parent)
        && recorded(best) == Some(cl.1)
    {
        return Some(if cl.0 == 0 {
            EQUAL_BEST
        } else {
            OUTDATED_BEST
        });
    }
    match cl_of(w, parent) {
        Some((_, (diff, sig))) if (diff + 1, sig) == cl => Some(CARRY),
        Some((ph, _)) if height > ph => Some(NEWER),
        _ => None,
    }
}

/// The coinbase value row of accepted block `id`: over the reward in the budget window, or
/// exactly the reward at a budget height off it.
fn value_row(w: &World, id: usize) -> Option<&'static str> {
    let b = &w.blocks[id];
    let parent = b.parent?;
    let plan = BlockPlan::from_block(&b.built.as_ref()?.bytes).ok()?;
    let (cb, body) = plan.txs.split_first()?;
    let paid: i64 = cb.outputs.iter().map(|(v, _)| v).sum();
    let eras = w.evo.as_ref()?.mirror().eras(b.height);
    let reward = subsidy_at(b.height, eras.v20).ok()? + fee_total(body, &w.utxos(parent));
    match budget_window(b.height) {
        Some(true) if paid > reward => Some(BUDGET_OVERPAY_ACCEPTED),
        Some(false) if paid == reward => Some(BUDGET_EXACT_REWARD),
        _ => None,
    }
}
