//! Synchronization management for the Dash SPV client.

mod block_headers;
mod blocks;
mod chain_input;
mod chainlock;
mod events;
mod filter_headers;
mod filters;
mod header_completion;
mod identifier;
mod instantsend;
mod masternodes;
#[cfg(test)]
pub(crate) use masternodes::caught_up;
mod mempool;
mod progress;
mod requests;
mod sync_coordinator;
mod sync_manager;

pub(crate) use block_headers::ChainIo;
pub use block_headers::{BlockHeadersManager, BlockHeadersProgress};
pub use blocks::{BlocksManager, BlocksProgress};
#[cfg(test)]
pub(crate) use chainlock::ClOwner;
pub use chainlock::{ChainLockManager, ChainLockProgress};
pub use filter_headers::{FilterHeadersManager, FilterHeadersProgress};
pub use filters::{FiltersManager, FiltersProgress};
pub use instantsend::{InstantSendManager, InstantSendProgress};
#[cfg(test)]
pub(crate) use instantsend::{CACHE_TTL, PEER_CHECKS, PENDING_TTL};
pub use masternodes::{MasternodesManager, MasternodesProgress};
pub(crate) use mempool::{check_output_values, MempoolManager};
pub use mempool::{BroadcastConfig, BroadcastHoldout, BroadcastResult, MempoolProgress};

pub use events::{InitialSyncPhase, MnDiagnostic, SyncEvent};
pub(crate) use header_completion::HeaderCompletionGate;
pub use identifier::ManagerIdentifier;
pub use progress::{ProgressPercentage, SyncProgress, SyncState};
#[cfg(all(test, feature = "__fault-hooks"))]
pub(crate) use sync_coordinator::sync_event_bus;
pub use sync_coordinator::{Managers, SyncCoordinator};
#[cfg(test)]
pub(crate) use sync_manager::TaskEnds;
pub use sync_manager::{SyncManager, SyncManagerProgress, SyncManagerTaskContext};

/// Wallet block applications above the lowest committed scan, one entry per wallet insert a block
/// was applied to, owed to that insert alone by its removal count; both chain subscribers share it.
pub(crate) type AppliedBlocks = std::sync::Arc<
    tokio::sync::Mutex<
        std::collections::BTreeSet<(u32, dashcore::BlockHash, key_wallet_manager::WalletId, u64)>,
    >,
>;

pub(crate) const BEST_CHAINLOCK_METADATA_STORAGE_KEY: &str = "best_chainlock";
