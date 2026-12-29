//! [`WalletChain`]: what the wallet asks of the node.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::primitives::{BlockHash, OutPoint, TxHash};
use dash_consensus::{Block, TxRef};

use crate::{Amount, Script};

/// Core's `-mempoolexpiry`, in seconds. A light client uses it for the wallets' transactions.
pub const MEMPOOL_EXPIRY: i64 = 336 * 60 * 60;

/// Core's `interfaces::Chain`. A wallet may call it under its own lock, so no method calls back
/// into a wallet, except [`request_mempool_transactions`](Self::request_mempool_transactions)
/// into the sink it is given. Fee rates are duffs per kB.
// Core: interfaces/chain.h:128-360
pub trait WalletChain: Send + Sync {
    /// `getHeight`, with the block's hash. The events of the blocks up to it are queued.
    // Core: interfaces/chain.h:136
    fn tip(&self) -> Option<BlockKey>;

    /// `getBlockHash`, on the active chain.
    // Core: interfaces/chain.h:139
    fn block_hash(&self, height: i32) -> Option<BlockHash>;

    /// `findBlock`.
    // Core: interfaces/chain.h:183
    fn find_block(&self, hash: &BlockHash) -> Option<BlockMeta>;

    /// `FoundBlock::data`: `None` when the block is unknown, pruned or not stored.
    // Core: interfaces/chain.h:77
    fn read_block(&self, hash: &BlockHash) -> Result<Option<Arc<Block>>, ChainError>;

    /// `haveBlockOnDisk`.
    // Core: interfaces/chain.h:143
    fn have_block_on_disk(&self, height: i32) -> bool;

    /// `hasBlocks`: every ancestor of `hash` in the height range has its data.
    // Core: interfaces/chain.h:221
    fn has_blocks(&self, hash: &BlockHash, min_height: i32, max_height: Option<i32>) -> bool;

    /// `havePruned`.
    // Core: interfaces/chain.h:276
    fn have_pruned(&self) -> bool;

    /// `getTipLocator`.
    // Core: interfaces/chain.h:154
    fn tip_locator(&self) -> Vec<BlockHash>;

    /// `getActiveChainLocator`.
    // Core: interfaces/chain.h:158
    fn active_chain_locator(&self, hash: &BlockHash) -> Vec<BlockHash>;

    /// `findLocatorFork`.
    // Core: interfaces/chain.h:163
    fn find_locator_fork(&self, locator: &[BlockHash]) -> Option<i32>;

    /// `findFirstBlockWithTimeAndHeight`.
    // Core: interfaces/chain.h:189
    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Option<BlockKey>;

    /// `findAncestorByHeight`.
    // Core: interfaces/chain.h:193
    fn find_ancestor_by_height(&self, hash: &BlockHash, height: i32) -> Option<BlockKey>;

    /// `findAncestorByHash`: whether `ancestor` is `hash` or one of its ancestors.
    // Core: interfaces/chain.h:197
    fn is_ancestor(&self, hash: &BlockHash, ancestor: &BlockHash) -> bool;

    /// `findCommonAncestor`.
    // Core: interfaces/chain.h:203
    fn find_common_ancestor(&self, a: &BlockHash, b: &BlockHash) -> Option<BlockKey>;

    /// `guessVerificationProgress`.
    // Core: interfaces/chain.h:216
    fn guess_verification_progress(&self, hash: &BlockHash) -> f64;

    /// `isInitialBlockDownload`.
    // Core: interfaces/chain.h:282
    fn is_initial_block_download(&self) -> bool;

    /// `isReadyToBroadcast`.
    // Core: interfaces/chain.h:279
    fn is_ready_to_broadcast(&self) -> bool;

    /// `isV24Active`.
    // Core: interfaces/chain.h:273
    fn is_v24_active(&self) -> bool;

    /// `hasBlockFilterIndex`, for basic filters.
    // Core: interfaces/chain.h:166
    fn has_block_filter_index(&self) -> bool;

    /// `blockFilterMatchesAny`: `None` without a filter for the block.
    // Core: interfaces/chain.h:170
    fn block_filter_matches_any(&self, hash: &BlockHash, elements: &[Script]) -> Option<bool>;

    /// `findCoins`: fills each key from the coins and the mempool, `None` for a missing coin.
    // Core: interfaces/chain.h:212
    fn find_coins(&self, coins: &mut BTreeMap<OutPoint, Option<ChainCoin>>);

    /// `isInMempool`.
    // Core: interfaces/chain.h:224
    fn is_in_mempool(&self, txid: &TxHash) -> bool;

    /// `hasDescendantsInMempool`.
    // Core: interfaces/chain.h:227
    fn has_descendants_in_mempool(&self, txid: &TxHash) -> bool;

    /// `getTransactionAncestry`.
    // Core: interfaces/chain.h:238
    fn transaction_ancestry(&self, txid: &TxHash) -> Ancestry;

    /// `getPackageLimits`: the ancestor and descendant counts allowed.
    // Core: interfaces/chain.h:243
    fn package_limits(&self) -> (u32, u32);

    /// `checkChainLimits`.
    // Core: interfaces/chain.h:246
    fn check_chain_limits(&self, tx: &TxRef) -> Result<(), String>;

    /// `broadcastTransaction`: to the mempool, and to the peers when `relay`.
    // Core: interfaces/chain.h:232
    fn broadcast_transaction(
        &self,
        tx: &TxRef,
        max_tx_fee: Amount,
        relay: bool,
    ) -> Result<(), String>;

    /// `isNonStandardSpecialTx`: the reason when it is.
    // Core: interfaces/chain.h:269
    fn is_non_standard_special_tx(&self, tx: &TxRef) -> Option<String>;

    /// `estimateSmartFee`.
    // Core: interfaces/chain.h:249
    fn estimate_smart_fee(&self, blocks: u32, conservative: bool) -> FeeEstimate;

    /// `estimateMaxBlocks`.
    // Core: interfaces/chain.h:252
    fn estimate_max_blocks(&self) -> u32;

    /// `mempoolMinFee`.
    // Core: interfaces/chain.h:255
    fn mempool_min_fee(&self) -> Amount;

    /// `relayMinFee`.
    // Core: interfaces/chain.h:258
    fn relay_min_fee(&self) -> Amount;

    /// `relayIncrementalFee`.
    // Core: interfaces/chain.h:261
    fn relay_incremental_fee(&self) -> Amount;

    /// `relayDustFee`.
    // Core: interfaces/chain.h:264
    fn relay_dust_fee(&self) -> Amount;

    /// `isInstantSendLockedTx`.
    // Core: interfaces/chain.h:173
    fn is_instant_send_locked(&self, txid: &TxHash) -> bool;

    /// `hasChainLock`.
    // Core: interfaces/chain.h:176
    fn has_chain_lock(&self, height: i32, hash: &BlockHash) -> bool;

    /// `listMNCollaterials`: which of these outputs are a masternode's collateral, a ProRegTx's
    /// own collateral output included. It may wait for the chain, so never call it on the thread
    /// that delivers the events.
    // Core: interfaces/chain.h:179
    fn list_mn_collaterals(&self, outputs: &[(TxRef, u32)]) -> Result<Vec<OutPoint>, ChainError>;

    /// `handleNotifications`: `sink` hears every event from now on.
    // Core: interfaces/chain.h:315
    fn handle_notifications(&self, sink: Arc<dyn ChainNotifications>) -> Box<dyn Handler>;

    /// `SyncWithValidationInterfaceQueue`: returns once every event queued before the call has
    /// reached its sinks. A wallet that loads calls it before it listens itself.
    // Core: interfaces/chain.h:319
    fn sync_notifications(&self) -> Result<(), ChainError>;

    /// `requestMempoolTransactions`: tells `sink` of every transaction in the mempool, on this
    /// thread, of each after those that it spends from.
    // Core: interfaces/chain.h:352
    fn request_mempool_transactions(&self, sink: &dyn ChainNotifications);

    /// Whether the chain itself finds each wallet's blocks, as a light client does, so that a load
    /// does not rescan. False for the node.
    fn scans_for_wallets(&self) -> bool;

    /// Asks a chain that [scans for its wallets](Self::scans_for_wallets) to look for the blocks of
    /// `wallet` again, from height `from` on. It returns at once. The answer is a
    /// [`chain_state_flushed`](ChainNotifications::chain_state_flushed) to that wallet alone, with
    /// the locator of the block before `from` or of an earlier one, and the blocks follow it. The
    /// wallet remembers what it asked for until then, also over a restart.
    fn request_scan(&self, _wallet: &str, _from: i32) {}

    /// As [`request_scan`](Self::request_scan) for keys made at `time`, when the chain starts too
    /// late for them: it goes back to an earlier start first, and the other wallets are looked at
    /// again too.
    fn request_older_scan(&self, _wallet: &str, _time: i64) {}

    /// `shutdownRequested`.
    // Core: interfaces/chain.h:285
    fn shutdown_requested(&self) -> bool;

    /// `initMessage`.
    // Core: interfaces/chain.h:288
    fn init_message(&self, message: &str);

    /// `initWarning`.
    // Core: interfaces/chain.h:291
    fn init_warning(&self, message: &str);

    /// `SetMiscWarning`: the node's `warnings`, instead of the one before.
    // Core: warnings.cpp:24
    fn set_misc_warning(&self, warning: &str);

    /// `initError`.
    // Core: interfaces/chain.h:294
    fn init_error(&self, message: &str);

    /// `showProgress`; `progress` is a percentage.
    // Core: interfaces/chain.h:297
    fn show_progress(&self, title: &str, progress: i32, resume_possible: bool);

    /// `getSettingsList`.
    // Core: interfaces/chain.h:335
    fn settings_list(&self, name: &str) -> Vec<String>;

    /// `getRwSetting`, as JSON text.
    // Core: interfaces/chain.h:338
    fn rw_setting(&self, name: &str) -> Option<String>;

    /// `updateRwSetting`, with JSON text; `None` removes it. False when the file was not written.
    // Core: interfaces/chain.h:342
    fn update_rw_setting(&self, name: &str, value: Option<String>, write: bool) -> bool;

    /// `rpcRunLater`: replaces a pending timer of the same name. The caller may have a wallet's
    /// lock, which `f` takes too: this neither runs `f` nor waits for the timer it replaces.
    // Core: interfaces/chain.h:329
    fn run_later(&self, name: &str, delay_secs: i64, f: Box<dyn FnOnce() + Send>);

    /// `GetTime`, mock time included.
    // Core: util/time.h:106
    fn now(&self) -> i64;
}

/// Core's `interfaces::Handler`: a registration that ends when it is disconnected or dropped.
// Core: interfaces/handler.h
pub trait Handler: Send {
    fn disconnect(self: Box<Self>);
}

/// Core's `interfaces::Chain::Notifications`. Events arrive one at a time, in the node's order.
// Core: interfaces/chain.h:300-311
pub trait ChainNotifications: Send + Sync {
    fn transaction_added_to_mempool(&self, tx: &TxRef, accept_time: i64, sequence: u64);
    fn transaction_removed_from_mempool(
        &self,
        tx: &TxRef,
        reason: MempoolRemovalReason,
        sequence: u64,
    );

    /// A block at or below the wallet's last block is applied, and does not move the last block
    /// back: only [`block_disconnected`](Self::block_disconnected) and
    /// [`rewound`](Self::rewound) do.
    fn block_connected(&self, block: &BlockInfo);

    fn block_disconnected(&self, block: &BlockInfo);
    fn updated_block_tip(&self);
    fn chain_state_flushed(&self, locator: &[BlockHash]);
    fn notify_chain_lock(&self, block: &BlockKey);
    fn notify_transaction_lock(&self, tx: &TxRef);

    /// A light client has covered every block up to `to` for this wallet, without block data: the
    /// last block moves to `to`, never back. The node does not send it.
    fn advanced(&self, to: &BlockKey);

    /// A light client's rewind: every confirmation above `to` is undone, without block data.
    fn rewound(&self, to: &BlockKey);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockKey {
    pub hash: BlockHash,
    pub height: i32,
}

/// Core's `interfaces::BlockInfo`, with the times the wallet reads from the block index.
// Core: interfaces/chain.h:92
#[derive(Clone)]
pub struct BlockInfo {
    pub key: BlockKey,
    pub prev: BlockHash,
    pub time: i64,
    pub max_time: i64,
    pub data: Arc<Block>,
}

/// What Core's `FoundBlock` can ask for.
// Core: interfaces/chain.h:61
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockMeta {
    pub key: BlockKey,
    pub time: i64,
    /// `GetBlockTimeMax`: the latest time of the block and its ancestors.
    pub max_time: i64,
    /// `GetMedianTimePast`.
    pub mtp: i64,
    pub in_active_chain: bool,
    /// The next block on the active chain, when this one is on it.
    pub next: Option<BlockHash>,
    pub has_data: bool,
}

/// Core's `Coin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCoin {
    pub value: Amount,
    pub script: Script,
    pub height: i32,
    pub coinbase: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ancestry {
    pub ancestors: u64,
    pub descendants: u64,
    pub ancestor_size: u64,
    pub ancestor_fees: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeEstimate {
    /// 0 when there is no estimate.
    pub rate_per_kb: Amount,
    pub returned_target: u32,
    pub reason: FeeReason,
}

/// Core's `FeeReason`.
// Core: policy/fees.h:57
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeReason {
    None,
    HalfEstimate,
    FullEstimate,
    DoubleEstimate,
    Conservative,
    MempoolMin,
    PayTxFee,
    Fallback,
    Required,
}

/// Core's `MemPoolRemovalReason`.
// Core: txmempool.h:237
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MempoolRemovalReason {
    Expiry,
    SizeLimit,
    Reorg,
    Block,
    Conflict,
    Manual,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("shutting down")]
    Stopped,
    #[error("called from a thread that may not wait")]
    NoWait,
    #[error("{0}")]
    Io(String),
}
