//! The payable-masternode rule on the evo schedules (DESIGN-O2b-5 §1.0, R3; DEC-1666 (d)):
//! every input keeps at least one payable masternode (registered, not PoSe-banned) at every
//! height. The generator reads the count from the model's masternode list and drops an op
//! whose block would leave none, as it drops an intent whose bank slot is unused.

#[cfg(test)]
mod tests;

use dash_dml::MnList;

use super::build::BlockPlan;
use super::evo;
use super::world::World;

/// The census name of an op the rule dropped.
pub const DROPPED: &str = "payable_mn";

/// The payable masternodes of `list`: the valid ones (`!IsBanned()`).
pub fn count(list: &MnList) -> usize {
    list.iter_valid().count()
}

/// Whether the block `plan` builds on `parent` keeps a payable masternode in the model: its
/// list after the block has one, or the parent's had none. A block the model cannot apply
/// changes no list.
pub fn keeps_one(w: &mut World, parent: usize, plan: &BlockPlan) -> bool {
    let Ok(after) = evo::list_after(w, parent, plan) else {
        return true;
    };
    count(&after) > 0 || evo::state(w, parent).is_ok_and(|before| count(&before.list) == 0)
}
