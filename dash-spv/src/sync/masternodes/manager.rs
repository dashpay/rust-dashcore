//! Masternode manager.
//!
//! On a chain with masternodes on, dash-mnlist's driver and owner make every masternode request:
//! the manager routes their replies and reports their progress. It emits
//! `MasternodeStateUpdated` events.

use tokio::sync::RwLock;

use crate::client::chain::MnRoute;
use crate::storage::BlockHeaderStorage;
use crate::sync::{MasternodesProgress, SyncState};

/// The masternode sync's manager. On its route ([`Self::with_route`]) it sends the driver's and
/// the owner's replies on and reports their progress; without one it is inert and reports
/// progress only.
pub struct MasternodesManager {
    /// Current progress of the manager.
    pub(super) progress: MasternodesProgress,
    /// dash-mnlist's driver and owner, which make every request on a chain with masternodes on:
    /// the manager only routes their replies and reports their progress.
    pub(super) route: Option<MnRoute>,
    /// The owner's list (height, block) at the last `MasternodeStateUpdated` on the route.
    pub(super) listed: Option<(u32, dash_primitives::BlockHash)>,
}

impl MasternodesManager {
    /// A manager with no route, its target the stored header tip. Its height is 0 until the
    /// owner publishes its first list.
    pub(crate) async fn new<H: BlockHeaderStorage>(header_storage: &RwLock<H>) -> Self {
        let header_tip = header_storage.read().await.get_tip_height().await.unwrap_or(0);
        let mut progress = MasternodesProgress::default();
        progress.update_target_height(header_tip);
        progress.update_block_header_tip_height(header_tip);
        progress.set_state(SyncState::WaitingForConnections);
        Self {
            progress,
            route: None,
            listed: None,
        }
    }

    /// The manager on `route`: it sends no request of its own.
    pub(crate) fn with_route(mut self, route: MnRoute) -> Self {
        self.route = Some(route);
        self
    }
}

impl std::fmt::Debug for MasternodesManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasternodesManager").field("progress", &self.progress).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::MessageType;
    use crate::storage::{DiskStorageManager, StorageManager};
    use crate::sync::sync_manager::SyncManager;
    use crate::sync::{ManagerIdentifier, SyncManagerProgress};

    async fn create_test_manager() -> MasternodesManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        MasternodesManager::new(&*storage.block_headers()).await
    }

    #[tokio::test]
    async fn test_masternode_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::Masternode);
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert_eq!(manager.wanted_message_types(), [MessageType::MnListDiff, MessageType::QrInfo]);
        assert_eq!(manager.progress.current_height(), 0);
    }

    #[tokio::test]
    async fn test_masternode_manager_progress() {
        let mut manager = create_test_manager().await;
        manager.progress.update_current_height(500);
        manager.progress.update_target_height(1000);
        manager.progress.add_diffs_processed(10);
        manager.progress.add_qr_infos_requested(3);
        manager.progress.add_validated_cycles(2);
        manager.progress.add_rotation_cycles(4);

        let progress = manager.progress();
        if let SyncManagerProgress::Masternodes(progress) = progress {
            assert_eq!(progress.current_height(), 500);
            assert_eq!(progress.target_height(), 1000);
            assert_eq!(progress.diffs_processed(), 10);
            assert_eq!(progress.qr_infos_requested(), 3);
            assert_eq!(progress.validated_cycles(), 2);
            assert_eq!(progress.rotation_cycles(), 4);
            assert!(progress.last_activity().elapsed().as_secs() < 1);
        } else {
            panic!("Expected SyncManagerProgress::Masternodes");
        }
    }
}
