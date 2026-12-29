//! The ProTx family's run-level row `evo.payee.next` (DESIGN-O2b-5 §1.1, MGR DEC-3134): a
//! generated block both sides accept whose coinbase pays the payee Core's post `mnl` names for
//! its parent. `cb_payee_wrong` is its reject partner; the payable-masternode drop is apart.

use std::collections::BTreeMap;

use dash_dml::Dmn;
use dash_dml::codec::canonical_mn_list_hash;
use dash_oracle_sys::{ChainHash, ChainOp, Post};
use dash_types::Numeric as _;

use crate::chain::build::BlockPlan;
use crate::chain::generate::{Planned, What};
use crate::chain::world::World;

pub const PAYEE_NEXT: &str = "evo.payee.next";

#[derive(Debug, Default)]
pub struct Rows {
    /// Core's post `mnl` after each block a step made the tip, by block id.
    core_mnl: BTreeMap<usize, ChainHash>,
}

impl Rows {
    /// A block step: credits [`PAYEE_NEXT`] where `both` sides accepted it (MGR DEC-3126) and its
    /// coinbase pays the payee of the model's list at its parent, that list's hash being Core's
    /// post `mnl` there; then notes Core's `post` `mnl` if the block is the tip.
    pub fn see(
        &mut self,
        w: &World,
        p: &Planned,
        post: &Post,
        both: bool,
        rows: &mut Vec<&'static str>,
    ) {
        let (ChainOp::Block(_), &What::Block(id)) = (&p.op, &p.what) else {
            return;
        };
        if both && pays_core_payee(w, id, &self.core_mnl) {
            rows.push(PAYEE_NEXT);
        }
        if let (true, Some(Some(mnl))) = (w.tip == id, post.mnl) {
            self.core_mnl.insert(id, mnl);
        }
    }
}

/// Whether block `id`'s coinbase pays every owner payout of the payee of its parent's list,
/// read off the model where its hash is Core's post `mnl` for the parent (`core`).
fn pays_core_payee(w: &World, id: usize, core: &BTreeMap<usize, ChainHash>) -> bool {
    let b = &w.blocks[id];
    let (Some(parent), Some(built)) = (b.parent, b.built.as_ref()) else {
        return false;
    };
    let (Some(want), Some(mut evo)) = (core.get(&parent), w.evo.clone()) else {
        return false;
    };
    let Ok(at) = evo.state(w, parent) else {
        return false;
    };
    if ChainHash(canonical_mn_list_hash(&at.list).to_lendian()) != *want {
        return false;
    }
    let rules = evo.mirror().eras(b.height).payee_rules();
    let Some(payee) = at.list.payee(rules) else {
        return false;
    };
    let Some(coinbase) =
        BlockPlan::from_block(&built.bytes).ok().and_then(|p| p.txs.first().cloned())
    else {
        return false;
    };
    payouts(payee).iter().all(|s| coinbase.outputs.iter().any(|(_, out)| out == s))
}

/// `dmn`'s owner payout scripts: its payout shares, else its one payout script.
fn payouts(dmn: &Dmn) -> Vec<Vec<u8>> {
    if dmn.cold.payouts.is_empty() {
        vec![dmn.cold.script_payout.to_vec()]
    } else {
        dmn.cold.payouts.iter().map(|s| s.script_payout().as_bytes().to_vec()).collect()
    }
}
