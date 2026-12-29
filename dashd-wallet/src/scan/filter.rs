//! The fast scan of a descriptor wallet: with the node's block filter index it reads only the
//! blocks that may have one of the wallet's scripts.

use dashd_wallet_api::ops::flags;
use dashd_wallet_api::{BlockKey, Script, WalletChain};

use crate::spk::registry::Registry;
use crate::state::WalletState;

/// The scripts that the filters are asked for.
// Core: wallet/wallet.cpp:308 FastWalletRescanFilter
pub(super) struct ScanFilter {
    /// The one that gave `scripts`. An undone change gives its number to the next one, but nobody
    /// asks in between: the lock is released after the undo, and a group of writes that fails ends
    /// the scan or every later change.
    generation: Option<u64>,
    scripts: Vec<Script>,
}

impl ScanFilter {
    /// `None` for a wallet or a node without what it needs.
    pub fn new(state: &WalletState) -> Option<ScanFilter> {
        let is_fast =
            state.flags() & flags::DESCRIPTORS != 0 && state.chain().has_block_filter_index();
        is_fast.then(|| ScanFilter {
            generation: None,
            scripts: Vec::new(),
        })
    }

    /// Takes the scripts that came since the last block: a payment in it can add to the pools, and
    /// an import can come at any time.
    pub fn update(&mut self, registry: &Registry) {
        if self.generation != Some(registry.generation()) {
            self.generation = Some(registry.generation());
            self.scripts = registry.scripts().cloned().collect();
        }
    }

    /// False when nothing in the block is the wallet's. A block without a filter is read.
    pub fn may_concern(&self, chain: &dyn WalletChain, block: &BlockKey) -> bool {
        let found = chain.block_filter_matches_any(&block.hash, &self.scripts);
        let why = match found {
            Some(false) => return false,
            Some(true) => "filter matched",
            None => "WARNING: block filter not found!",
        };
        tracing::debug!(
            target: "scan",
            "Fast rescan: inspect block {} [{}] ({why})",
            block.height,
            block.hash
        );
        true
    }
}
