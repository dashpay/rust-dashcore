//! Core's `CDSNotificationInterface`, for its `m_dstxman` calls. It runs on the signals callback
//! thread, which carries the no-wait marker, so it reads only V's published view (`tip`,
//! `has_chain_lock`, the block index) and SP1's sync state, never a V query.

use std::sync::Arc;

use dash_consensus::{Block, BlockId, TxRef};
use dash_primitives::{BlockHash, TxHash};
use dashd_chainstate::chain::{ChainLockSig, ChainViewHandle, Cont, ValidationInterface};
use dashd_coinjoin::dstx::DstxRuntime;
use dashd_coinjoin::env::MempoolListener;
use dashd_coinjoin::server::ServerClock;

use super::adapters::{NodeChainView, NodeServerClock};

/// The DSTX half of `g_ds_notification_interface`, installed right after its `mn_sync` half
/// so a new tip reaches the sync before the DSTX check. The gates are [`DstxRuntime`]'s.
// Core: dsnotificationinterface.cpp:55-104 at v24.0.0
pub struct DstxListener {
    dstx: Arc<DstxRuntime>,
    chain: NodeChainView,
    view: ChainViewHandle,
    clock: NodeServerClock,
}

impl DstxListener {
    pub fn new(
        dstx: Arc<DstxRuntime>,
        chain: NodeChainView,
        view: ChainViewHandle,
        clock: NodeServerClock,
    ) -> Self {
        Self {
            dstx,
            chain,
            view,
            clock,
        }
    }

    fn at(&self, id: BlockId) -> Option<(i32, BlockHash)> {
        let e = self.view.entry(id)?;
        Some((i32::try_from(e.height).ok()?, e.hash))
    }
}

fn txids(block: &Block) -> impl Iterator<Item = TxHash> {
    block.txs().iter().map(|tx| tx.txid())
}

impl ValidationInterface for DstxListener {
    /// `UpdatedBlockTip(pindexNew, nullptr, ibd)`.
    // Core: dsnotificationinterface.cpp:31-35
    fn initialize_current_block_tip(&self, tip: Option<BlockId>, ibd: bool) {
        if let Some(tip) = tip {
            self.updated_block_tip(tip, None, ibd);
        }
    }

    // Core: dsnotificationinterface.cpp:55-67
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        let fork = fork.and_then(|f| self.at(f));
        self.dstx.updated_block_tip(self.at(new), fork, ibd, &self.chain, self.clock.now());
    }

    // Core: dsnotificationinterface.cpp:80-83
    fn block_connected(&self, block: &Arc<Block>, id: BlockId) -> Cont {
        if let Some((height, _)) = self.at(id) {
            self.dstx.block_connected(txids(block), height);
        }
        Cont::Done
    }

    // Core: dsnotificationinterface.cpp:85-88
    fn block_disconnected(&self, block: &Arc<Block>, _: BlockId) {
        self.dstx.block_disconnected(txids(block));
    }

    /// On the signals thread, after the pool's admission; it reads only the DSTX map.
    // Core: dsnotificationinterface.cpp:74-78
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        self.dstx.transaction_added_to_mempool(&tx.txid());
    }

    // Core: dsnotificationinterface.cpp:98-104
    fn notify_chain_lock(&self, id: BlockId, _: &Arc<ChainLockSig>) {
        self.dstx.notify_chain_lock(self.at(id), &self.chain, self.clock.now());
    }
}
