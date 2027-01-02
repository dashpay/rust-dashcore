//! Synchronization management for the Dash SPV client.

use dashcore::ephemerealdata::chain_lock::ChainLock;

use crate::error::{StorageError, StorageResult};
use crate::storage::MetadataStorage;

mod block_headers;
mod blocks;
mod chainlock;
mod events;
mod filter_headers;
mod filters;
mod identifier;
mod instantsend;
mod masternodes;
mod mempool;
mod progress;
mod sync_coordinator;
mod sync_manager;

pub use block_headers::{BlockHeadersManager, BlockHeadersProgress};
pub use blocks::{BlocksManager, BlocksProgress};
pub use chainlock::{ChainLockManager, ChainLockProgress};
pub use filter_headers::{FilterHeadersManager, FilterHeadersProgress};
pub use filters::{FiltersManager, FiltersProgress};
pub use instantsend::{InstantSendManager, InstantSendProgress};
pub use masternodes::{MasternodesManager, MasternodesProgress};
pub(crate) use mempool::MempoolManager;
pub use mempool::{BroadcastConfig, BroadcastHoldout, BroadcastResult, MempoolProgress};

pub use events::SyncEvent;
pub use identifier::ManagerIdentifier;
pub use progress::{ProgressPercentage, SyncProgress, SyncState};
pub use sync_coordinator::{Managers, SyncCoordinator};
pub use sync_manager::{SyncManager, SyncManagerProgress, SyncManagerTaskContext};

const BEST_CHAINLOCK_METADATA_STORAGE_KEY: &str = "best_chainlock";

/// Returns the best ChainLock stored in `metadata`. One that does not decode is logged and treated
/// as absent, because peers send the ChainLock again.
async fn load_best_chainlock<M: MetadataStorage>(metadata: &M) -> StorageResult<Option<ChainLock>> {
    match metadata.load_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await {
        Err(StorageError::Corruption(e)) => {
            tracing::warn!("Ignoring the stored ChainLock: {e}");
            Ok(None)
        }
        chain_lock => chain_lock,
    }
}
