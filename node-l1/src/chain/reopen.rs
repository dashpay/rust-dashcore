//! DESIGN-O2b-5 §5.2 5c O3 [OPUS-ONLY]: the rows of a RESTART or KILL after an in-session ProTx
//! op (MGR DEC-3123). The reopen guard drops such a restart, so only a test that turns the guard
//! off (`Runner::without_reopen_guard`) reaches them.

use dash_oracle_sys::{ChainOp, RestartKind};

use super::generate::carries_protx;

pub const RESTART_CLEAN_AFTER: &str = "evo.protx.restart_clean_after";
pub const KILL_AFTER: &str = "evo.protx.kill_after";

/// Whether a block carrying a ProTx was accepted on both sides earlier in the input.
#[derive(Default)]
pub struct Rows {
    protx: bool,
}

impl Rows {
    /// Credits a clean restart or a KILL accepted on both sides (`both`) after such a block.
    pub fn see(&mut self, op: &ChainOp, both: bool, rows: &mut Vec<&'static str>) {
        if !both {
            return;
        }
        match op {
            ChainOp::Block(_) => self.protx |= carries_protx(op),
            ChainOp::Restart(kind) if self.protx => rows.push(match kind {
                RestartKind::Clean => RESTART_CLEAN_AFTER,
                RestartKind::Kill => KILL_AFTER,
            }),
            _ => {}
        }
    }
}
