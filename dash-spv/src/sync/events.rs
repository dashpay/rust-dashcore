use crate::sml_engine::QRInfoFeedResult;
use crate::sync::mempool::BroadcastResult;
use crate::sync::ManagerIdentifier;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::FilterHeader;
use dashcore::{BlockHash, ScriptBuf, Txid};
use key_wallet_manager::{FilterMatchKey, WalletId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;

/// Events that managers can emit and subscribe to.
///
/// Each event represents a meaningful state change that other managers
/// may need to react to.
#[derive(Debug, Clone)]
pub enum SyncEvent {
    /// A sync manager has started a sync operation.
    ///
    /// Emitted by: any sync manager via its `start()` implementation
    SyncStart {
        /// Identifies which manager started syncing.
        identifier: ManagerIdentifier,
    },
    /// New block headers have been stored.
    ///
    /// Emitted by: `BlockHeadersManager`
    /// Consumed by: `MasternodesManager`, `FilterHeadersManager`
    BlockHeadersStored {
        /// New tip height after storage
        tip_height: u32,
    },

    /// Headers have reached the chain tip (initial sync complete).
    ///
    /// Emitted by: `BlockHeadersManager`
    /// Consumed by: `MasternodesManager` (to start masternode sync)
    BlockHeaderSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
    },

    /// New filter headers have been stored.
    ///
    /// Emitted by: `FilterHeadersManager`
    /// Consumed by: `FiltersManager`
    FilterHeadersStored {
        /// Lowest height stored in this batch
        start_height: u32,
        /// Highest height stored in this batch
        end_height: u32,
        /// New tip height after storage
        tip_height: u32,
    },

    /// Filter headers have reached the chain tip (initial sync complete).
    ///
    /// Emitted by: `FilterHeadersManager`
    /// Consumed by: `FiltersManager`
    FilterHeadersSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
    },

    /// A filter does not match the filter header stored for its block. It is dropped and asked
    /// for again. Each peer is reported at most once a second.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `FilterHeadersManager`, which finds out whether the peer or the stored
    /// filter header is wrong
    FilterMismatch {
        /// Height of the block
        height: u32,
        /// The peer that sent the filter
        peer: SocketAddr,
    },

    /// The stored filter headers are wrong from a height on.
    ///
    /// Emitted by: `FilterHeadersManager`
    /// Consumed by: The client, which drops them and the filters from there, and scans those
    /// blocks again
    FilterHeadersRejected {
        /// Height of the first wrong filter header
        height: u32,
        /// The right one
        header: FilterHeader,
    },

    /// Filters have been stored and are ready for matching.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: (informational, used for progress tracking)
    FiltersStored {
        /// Lowest height stored
        start_height: u32,
        /// Highest height stored
        end_height: u32,
    },

    /// Filter sync has reached the chain tip (all filters processed).
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `BlocksManager` (to transition to Synced)
    FiltersSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
    },

    /// Filters matched the wallet, blocks need downloading.
    ///
    /// Each block is tagged with the wallets whose addresses matched its filter,
    /// so the block is processed only for those wallets.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `BlocksManager`
    BlocksNeeded {
        /// Blocks to download (height-ordered by `FilterMatchKey`), each
        /// associated with the wallet ids that need it.
        blocks: BTreeMap<FilterMatchKey, BTreeSet<WalletId>>,
    },

    /// Block downloaded and processed through wallet. Also emitted for each
    /// re-application of a stored block, with the one wallet it was re-applied for.
    ///
    /// Emitted by: `BlocksManager`
    /// Consumed by: `FiltersManager` (for gap limit rescanning),
    ///              `MempoolManager` (to remove confirmed txs)
    BlockProcessed {
        /// Hash of the processed block
        block_hash: BlockHash,
        /// Height of the processed block
        height: u32,
        /// Wallets the block was actually processed for.
        wallets: BTreeSet<WalletId>,
        /// Cached scriptPubKeys for addresses freshly derived via wallet
        /// gap-limit maintenance, attributed to the wallet that produced them.
        new_scripts: BTreeMap<WalletId, Vec<ScriptBuf>>,
        /// Transaction IDs confirmed in this block that are relevant to the wallet
        confirmed_txids: Vec<Txid>,
    },

    /// Masternode state updated to a new height.
    ///
    /// Emitted by: `MasternodesManager`
    /// Consumed by: (informational, may be used for ChainLock validation)
    MasternodeStateUpdated {
        /// New masternode state height
        height: u32,
        /// QRInfo processing result, or `None` for a list-only update.
        /// `stored_cycle_height` can describe a partial cycle; `complete_cycle_height`
        /// reports when the engine holds every configured signing slot.
        qr_info_result: Option<QRInfoFeedResult>,
    },

    /// A manager encountered a recoverable error.
    ///
    /// Emitted by: Any manager
    /// Consumed by: Coordinator (for logging/monitoring)
    ManagerError {
        /// Which manager encountered the error
        manager: ManagerIdentifier,
        /// Error description
        error: String,
    },

    /// ChainLock received and processed.
    ///
    /// Emitted by: `ChainLockManager`
    /// Consumed by: External listeners, wallet state updates
    ChainLockReceived {
        /// The complete ChainLock data
        chain_lock: ChainLock,
        /// Whether the BLS signature was validated
        validated: bool,
    },

    /// InstantSend lock received and processed.
    ///
    /// Emitted by: `InstantSendManager`
    /// Consumed by: External listeners, mempool state updates
    InstantLockReceived {
        /// The complete InstantLock data
        instant_lock: InstantLock,
        /// Whether the BLS signature was validated
        validated: bool,
    },

    /// The network-level outcome of a self-broadcast transaction was
    /// determined: accepted (echoed back by non-recipient peers, InstantSend
    /// locked, or confirmed) or uncertain (no signal within the timeout).
    /// An `Uncertain` outcome may later be followed by an `Accepted` one.
    ///
    /// Emitted by: `MempoolManager`
    /// Consumed by: External listeners, `broadcast_transaction_and_wait`
    TransactionBroadcastResult {
        /// The broadcast transaction's txid
        txid: Txid,
        /// The determined outcome
        result: BroadcastResult,
    },

    /// A peer sent headers that branch off the stored chain below its tip.
    ///
    /// Emitted by: `BlockHeadersManager`
    /// Consumed by: The client, which drops the stored chain above the fork and syncs again
    ForkDetected {
        /// Height of the last block both chains share
        fork_height: u32,
    },

    /// Storage read back data that fails its checksum or does not decode.
    /// Reading a single header or filter header from a segment not in memory skips the
    /// checksum, so corruption there is not detected.
    ///
    /// Emitted by: Any manager whose storage read fails with `StorageError::Corruption`
    /// Consumed by: The client, which wipes the storage and syncs again
    StorageCorrupted {
        /// The corruption the storage reported
        error: String,
    },

    /// A wallet needs blocks below the lowest stored header.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `BlockHeadersManager`, which fills them in from the
    /// checkpoint at or below `height`
    HeadersBackfillNeeded {
        /// Lowest height a wallet needs
        height: u32,
    },

    /// Sync has reached the chain tip (all managers idle).
    ///
    /// Emitted on every not-synced to synced transition. Cycle 0 is the
    /// initial sync while subsequent cycles are incremental syncs triggered by
    /// new blocks arriving from the network.
    ///
    /// Emitted by: Coordinator
    /// Consumed by: External listeners
    SyncComplete {
        /// Final header tip height
        header_tip: u32,
        /// Sync cycle (0 = initial, 1+ = incremental)
        cycle: u32,
    },
}

impl fmt::Display for SyncEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncEvent::SyncStart {
                identifier,
            } => write!(f, "SyncStart(identifier={})", identifier),
            SyncEvent::BlockHeadersStored {
                tip_height,
            } => write!(f, "BlockHeadersStored(tip={})", tip_height),
            SyncEvent::BlockHeaderSyncComplete {
                tip_height,
            } => write!(f, "BlockHeaderSyncComplete(tip={})", tip_height),
            SyncEvent::FilterHeadersStored {
                start_height,
                end_height,
                tip_height,
            } => write!(
                f,
                "FilterHeadersStored({}-{}, tip={})",
                start_height, end_height, tip_height
            ),
            SyncEvent::FilterHeadersSyncComplete {
                tip_height,
            } => write!(f, "FilterHeadersSyncComplete(tip={})", tip_height),
            SyncEvent::FilterMismatch {
                height,
                peer,
            } => write!(f, "FilterMismatch(height={}, peer={})", height, peer),
            SyncEvent::FilterHeadersRejected {
                height,
                ..
            } => write!(f, "FilterHeadersRejected(from={})", height),
            SyncEvent::FiltersStored {
                start_height,
                end_height,
            } => write!(f, "FiltersStored({}-{})", start_height, end_height),
            SyncEvent::FiltersSyncComplete {
                tip_height,
            } => write!(f, "FiltersSyncComplete(tip={})", tip_height),
            SyncEvent::BlocksNeeded {
                blocks,
            } => write!(f, "BlocksNeeded(count={})", blocks.len()),
            SyncEvent::BlockProcessed {
                height,
                new_scripts,
                ..
            } => {
                let total: usize = new_scripts.values().map(|v| v.len()).sum();
                write!(f, "BlockProcessed(height={}, new_scripts={})", height, total)
            }
            SyncEvent::MasternodeStateUpdated {
                height,
                qr_info_result,
            } => match qr_info_result {
                Some(s) => write!(
                    f,
                    "MasternodeStateUpdated(height={}, qr_info={{stored_cycle_height={:?}, verified={}/{}}})",
                    height,
                    s.stored_cycle_height,
                    s.fully_verified_count,
                    s.rotated_quorum_count,
                ),
                None => write!(f, "MasternodeStateUpdated(height={})", height),
            },
            SyncEvent::ManagerError {
                manager,
                error,
                ..
            } => write!(f, "ManagerError({}, {})", manager, error),
            SyncEvent::ChainLockReceived {
                chain_lock,
                validated,
            } => write!(
                f,
                "ChainLockReceived(height={}, validated={})",
                chain_lock.block_height, validated
            ),
            SyncEvent::InstantLockReceived {
                instant_lock,
                validated,
            } => write!(
                f,
                "InstantLockReceived(txid={}, validated={})",
                instant_lock.txid, validated
            ),
            SyncEvent::TransactionBroadcastResult {
                txid,
                result,
            } => write!(f, "TransactionBroadcastResult(txid={}, result={})", txid, result),
            SyncEvent::ForkDetected {
                fork_height,
            } => write!(f, "ForkDetected(height={})", fork_height),
            SyncEvent::StorageCorrupted {
                error,
            } => write!(f, "StorageCorrupted({})", error),
            SyncEvent::HeadersBackfillNeeded {
                height,
            } => write!(f, "HeadersBackfillNeeded(height={})", height),
            SyncEvent::SyncComplete {
                header_tip,
                cycle,
            } => write!(f, "SyncComplete(tip={}, cycle={})", header_tip, cycle),
        }
    }
}
