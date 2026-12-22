//! Client lifecycle management.
//!
//! This module contains:
//! - Constructor (`new`)
//! - Shutdown logic (`stop`)
//! - Sync initiation (`start_sync`)
//! - Genesis block initialization
//! - Wallet data loading

use super::core::SyncLoop;
use super::core::SyncManagers;
use super::rescan::Rescans;
use super::{ClientConfig, DashSpvClient, EventHandler};
use crate::chain::checkpoints::CheckpointManager;
use crate::error::{Result, SpvError, StorageError};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::{
    BlockHeaderStorage, DiskStorageManager, FilterHeaderStorage, FilterStorage, MetadataStorage,
    PersistentBlockHeaderStorage, StorageManager,
};
use crate::sync::{
    BlockHeadersManager, BlocksManager, ChainLockManager, FilterHeadersManager, FiltersManager,
    InstantSendManager, Managers, MasternodesManager, MempoolManager, Strikes, SyncCoordinator,
};
use dashcore::hash_types::FilterHeader;
use dashcore::network::constants::NetworkExt;
use key_wallet_manager::WalletInterface;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;

/// Metadata key of the [`Rescans`].
const RESCANS_KEY: &str = "filter_rescans";

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// Create a new SPV client with the given configuration, network and wallet.
    pub async fn new(
        config: ClientConfig,
        network: N,
        wallet: Arc<RwLock<W>>,
        event_handlers: Vec<Arc<dyn EventHandler>>,
    ) -> Result<Self> {
        tracing::info!("{}", crate::version_info());

        // Validate configuration
        config.validate().map_err(SpvError::Config)?;
        config.apply_global_overrides().map_err(SpvError::Config)?;

        let mut storage = DiskStorageManager::new(&config).await?;

        let start_from_height = Self::resolve_start_height(&config, &wallet).await;

        // Initialize genesis block or checkpoint before creating managers,
        // so they can read the tip from storage during construction.
        Self::initialize_genesis_block(&config, start_from_height, &mut storage).await?;

        let masternode_engine = {
            if config.enable_masternodes {
                Some(storage.masternodes().read().await.engine())
            } else {
                None
            }
        };

        let strikes = Strikes::default();
        // Report the progress of the data already in storage before the first run.
        let initial_progress =
            Self::build_managers(&config, &storage, &wallet, masternode_engine.as_ref(), &strikes)
                .await?
                .progress();

        // Wrap storage in Arc<Mutex>
        let storage = Arc::new(Mutex::new(storage));

        let client = Self {
            config: Arc::new(RwLock::new(config)),
            network: Arc::new(network),
            storage,
            wallet,
            masternode_engine,
            sync_coordinator: Arc::new(Mutex::new(SyncCoordinator::new(initial_progress.clone()))),
            sync_loop: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            detached_tasks: Arc::new(Mutex::new(JoinSet::new())),
            event_handlers: Arc::new(event_handlers),
            rescanned: Arc::default(),
            strikes,
        };

        // Load wallet data from storage
        client.load_wallet_data().await?;

        // Emit initial progress so callers get immediate feedback
        for event_handler in client.event_handlers.iter() {
            event_handler.on_progress(&initial_progress);
        }

        Ok(client)
    }

    /// Resolve where to anchor the chain.
    ///
    /// An explicit `start_from_height` always wins. Otherwise fall back to the wallet
    /// birth height so we don't sync headers and filter headers from genesis when the
    /// wallet only cares about recent blocks. The wallet-derived height is floored at
    /// the network minimum: no HD/BIP39 wallet can predate mainnet's activation height,
    /// so a low or zero birth height must never drag mainnet sync below it.
    async fn resolve_start_height(config: &ClientConfig, wallet: &RwLock<W>) -> Option<u32> {
        match config.start_from_height {
            Some(height) => Some(height),
            None => {
                let birth_height = wallet.read().await.earliest_required_height().await;
                let start = birth_height.max(config.network.hd_wallet_sync_floor());
                (start > 0).then_some(start)
            }
        }
    }

    /// Build the sync managers enabled by `config` on top of `storage`.
    async fn build_managers(
        config: &ClientConfig,
        storage: &DiskStorageManager,
        wallet: &Arc<RwLock<W>>,
        masternode_engine: Option<&Arc<RwLock<MasternodeListEngine<PersistentBlockHeaderStorage>>>>,
        strikes: &Strikes,
    ) -> Result<SyncManagers<W>> {
        let mut managers: SyncManagers<W> = Managers::default();

        let checkpoint_manager = CheckpointManager::for_network(config.network);
        managers.block_headers = Some(
            BlockHeadersManager::new(
                storage.block_headers(),
                storage.metadata(),
                checkpoint_manager,
                config.network,
            )
            .await?,
        );

        if config.enable_filters {
            managers.filter_headers = Some(
                FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                    .await?
                    .with_filters(storage.filters())
                    .with_strikes(Arc::clone(strikes)),
            );
            managers.filters = Some(
                FiltersManager::new(
                    wallet.clone(),
                    storage.block_headers(),
                    storage.filter_headers(),
                    storage.filters(),
                    config
                        .start_from_height
                        .unwrap_or_else(|| config.network.hd_wallet_sync_floor()),
                )
                .await?,
            );
            managers.blocks = Some(
                BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks()).await,
            );
        }

        // Build masternode manager if enabled
        if let Some(masternode_list_engine) =
            masternode_engine.filter(|_| config.enable_masternodes)
        {
            managers.masternode = Some(
                MasternodesManager::new(
                    storage.block_headers(),
                    masternode_list_engine.clone(),
                    config.network,
                    Some(storage.masternodes()),
                )
                .await,
            );
            managers.chainlock = Some(
                ChainLockManager::new(
                    storage.block_headers(),
                    storage.metadata(),
                    masternode_list_engine.clone(),
                )
                .await?,
            );
            managers.instantsend = Some(InstantSendManager::new(masternode_list_engine.clone()));
        }

        // Build mempool manager if tracking is enabled
        if config.enable_mempool_tracking {
            let initial_hash = wallet.read().await.monitor_hash();
            managers.mempool = Some(
                MempoolManager::new(
                    wallet.clone(),
                    config.mempool_strategy,
                    config.max_mempool_transactions,
                    initial_hash,
                    config.broadcast_config(),
                )
                .with_activation_during_sync(config.mempool_during_sync, config.enable_filters),
            );
        }

        Ok(managers)
    }

    /// Build the sync managers, resuming from wherever storage left off.
    async fn build_sync_managers(&self) -> Result<SyncManagers<W>> {
        let config = self.config.read().await.clone();
        let mut storage = self.storage.lock().await;
        let start_from_height = Self::resolve_start_height(&config, &self.wallet).await;
        Self::initialize_genesis_block(&config, start_from_height, &mut storage).await?;

        Self::build_managers(
            &config,
            &storage,
            &self.wallet,
            self.masternode_engine.as_ref(),
            &self.strikes,
        )
        .await
    }

    async fn rescans(&self) -> Result<Option<Rescans>> {
        let metadata = self.storage.lock().await.metadata();
        let stored = metadata.read().await.load_metadata(RESCANS_KEY).await;
        match stored {
            Err(StorageError::Corruption(e)) => {
                tracing::warn!("The record of filter rescans is lost: {}", e);
                Ok(Some(Rescans::of_everything()))
            }
            stored => Ok(stored?),
        }
    }

    async fn store_rescans(&self, rescans: &Rescans) -> Result<()> {
        let value = serde_json::to_vec(rescans)
            .map_err(|e| StorageError::WriteFailed(format!("rescan metadata: {e}")))?;
        let metadata = self.storage.lock().await.metadata();
        metadata.write().await.store_metadata(RESCANS_KEY, &value).await?;
        Ok(())
    }

    /// Has the wallets that count blocks with wrong filters as scanned scan them again, and
    /// records how far they are.
    pub(super) async fn update_rescans(&self) -> Result<()> {
        let Some(stored) = self.rescans().await? else {
            return Ok(());
        };
        let mut rescans = stored.clone();
        rescans.update(&mut *self.wallet.write().await, &mut *self.rescanned.lock().await);
        if rescans != stored {
            self.store_rescans(&rescans).await?;
        }
        Ok(())
    }

    /// Wipes the storage but for the [`Rescans`], which the wallets still need.
    pub(super) async fn clear_chain_data(&self) -> Result<()> {
        let rescans = self.rescans().await.unwrap_or_else(|e| {
            tracing::warn!("Failed to keep the filter rescans: {}", e);
            None
        });
        self.storage.lock().await.clear().await?;
        if let Some(rescans) = rescans {
            self.store_rescans(&rescans).await?;
        }
        Ok(())
    }

    /// Start the sync managers, the network and the storage worker.
    pub(super) async fn start_sync(&self) -> Result<()> {
        self.rescanned.lock().await.clear();
        self.update_rescans().await?;
        let managers = self.build_sync_managers().await?;

        // Start all sync tasks before connecting to the network to make sure initial connection
        // events are handled correctly in the sync coordinator.
        let network: Arc<dyn NetworkManager> = self.network.clone();
        if let Err(e) = self.sync_coordinator.lock().await.start(managers, &network).await {
            tracing::error!("Failed to start sync coordinator: {}", e);
            return Err(SpvError::Sync(e));
        }

        self.network.start().await;

        // Start persisting last, so a failed start leaves nothing to stop.
        self.storage.lock().await.start().await;

        Ok(())
    }

    /// Stop the SPV client. Returns once nothing the client started holds its
    /// storage any more.
    pub async fn stop(&self) {
        let mut sync_loop = self.sync_loop.lock().await;
        if let Some(running) = sync_loop.take() {
            self.stop_locked(running).await;
        }
        drop(sync_loop);

        // Joined under the lock, so a concurrent `stop` waits for them too. A
        // task only stops the loop that spawned it, which has already spawned
        // all it does, so none waits on a loop that waits on this lock.
        let mut tasks = self.detached_tasks.lock().await;
        while let Some(result) = tasks.join_next().await {
            if let Err(e) = result {
                tracing::warn!("Detached client task failed: {}", e);
            }
        }
    }

    /// Stop the client if its sync loop `loop_id` failed. A loop that was
    /// stopped or replaced by a later `run` in the meantime is left alone.
    pub(super) async fn stop_failed(&self, loop_id: u64) {
        let mut sync_loop = self.sync_loop.lock().await;
        if let Some(failed) = sync_loop.take_if(|running| running.id == loop_id) {
            self.stop_locked(failed).await;
        }
    }

    /// Recover from a fork the sync loop `loop_id` detected at `fork_height`:
    /// stop the client, drop the stored chain and what the wallets recorded
    /// above the fork, and run again, so the client syncs onto the branch the
    /// network follows. A loop that was stopped or replaced in the meantime is
    /// left alone.
    ///
    /// Boxed because the client it runs again can recover from a fork too.
    pub(super) fn handle_fork(
        &self,
        fork_height: u32,
        loop_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            let mut sync_loop = self.sync_loop.lock().await;
            let Some(forked) = sync_loop.take_if(|running| running.id == loop_id) else {
                return Ok(());
            };
            self.stop_locked(forked).await;

            tracing::warn!("Fork at height {}, dropping the stored chain above it", fork_height);
            if let Err(e) = self.truncate_chain_above(fork_height).await {
                tracing::warn!("Fork at height {} not followed: {}", fork_height, e);
            }

            self.run_locked(&mut sync_loop).await
        })
    }

    /// Replaces the filter header at `height` with `header`, drops what was stored above it, and
    /// runs again, so those blocks are scanned again. A failure leaves the client stopped. A sync
    /// loop other than `loop_id` is left alone.
    ///
    /// Boxed because the client it runs again can find wrong filter headers too.
    pub(super) fn handle_wrong_filters(
        &self,
        height: u32,
        header: FilterHeader,
        loop_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            let mut sync_loop = self.sync_loop.lock().await;
            let Some(wrong) = sync_loop.take_if(|running| running.id == loop_id) else {
                return Ok(());
            };
            self.stop_locked(wrong).await;

            tracing::warn!("Replacing the filter headers and filters from height {}", height);
            self.correct_filter_header(height, header).await?;

            self.run_locked(&mut sync_loop).await
        })
    }

    /// `header` is stored rather than asked for again, since a peer could serve the wrong one.
    async fn correct_filter_header(&self, height: u32, header: FilterHeader) -> Result<()> {
        // Each step leaves a state that is found wrong again if the next one does not happen:
        // the rescans are known first, and the filters go before the headers that prove them.
        let tip = self.storage.lock().await.get_filter_tip_height().await?.unwrap_or(height);
        let rescans = Rescans::with_wrong_filters(self.rescans().await?, height, tip.max(height));
        self.store_rescans(&rescans).await?;

        let mut storage = self.storage.lock().await;
        storage.drop_filter_segments_from(height).await?;
        if let Some(last_right) = height.checked_sub(1) {
            FilterHeaderStorage::truncate_above(&mut *storage, last_right).await?;
        } else {
            storage.clear_filter_headers().await?;
        }
        storage.store_filter_headers_at_height(&[header], height).await?;
        Ok(())
    }

    /// Recover from a storage corruption the sync loop `loop_id` read back:
    /// stop the client, wipe the storage and run again, so the client syncs
    /// it again. A loop that was stopped or replaced in the meantime is left
    /// alone. A failed wipe leaves the client stopped and returns the error.
    ///
    /// Boxed because the client it runs again can recover from a corruption too.
    pub(super) fn handle_corruption(
        &self,
        error: String,
        loop_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            let mut sync_loop = self.sync_loop.lock().await;
            let Some(corrupted) = sync_loop.take_if(|running| running.id == loop_id) else {
                return Ok(());
            };
            self.stop_locked(corrupted).await;

            tracing::warn!("Storage corrupted, wiping it and syncing again: {}", error);
            self.clear_chain_data().await?;
            self.sync_coordinator.lock().await.reset_progress();

            self.run_locked(&mut sync_loop).await
        })
    }

    /// Drops what the wallets, the stored chain and the masternode engine hold
    /// above `height`.
    ///
    /// The wallets go first: a wallet refusing the fork leaves storage as it
    /// is, and storage failing after them keeps the fork unstored, so it is
    /// detected and retried. The storage truncates the engine it shares with
    /// the client.
    async fn truncate_chain_above(
        &self,
        height: u32,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.wallet.write().await.truncate_above(height)?;
        StorageManager::truncate_above(&mut *self.storage.lock().await, height).await?;
        Ok(())
    }

    /// Stop `sync_loop` and everything it drives. The caller holds the lock.
    pub(super) async fn stop_locked(
        &self,
        SyncLoop {
            id: _,
            task,
            shutdown,
            monitors,
            monitor_shutdown,
        }: SyncLoop,
    ) {
        // Stop the sync loop before tearing anything down so it cannot lock the
        // sync coordinator again. This prevents a tick from racing against the
        // shutdown below.
        self.running.store(false, Ordering::Release);
        shutdown.cancel();
        if let Err(e) = task.await {
            tracing::warn!("Sync loop task failed: {}", e);
        }

        // Shut down sync coordinator: signals cancellation and waits for manager
        // tasks to drain before we tear down the network and storage layers.
        if let Err(e) = self.sync_coordinator.lock().await.shutdown().await {
            tracing::warn!("Error shutting down sync coordinator: {}", e);
        }

        // Stop the network
        self.network.stop().await;

        // Only now, so the handlers hear the peers the network just dropped.
        monitor_shutdown.cancel();
        for monitor in monitors {
            if let Err(e) = monitor.await {
                tracing::warn!("Event monitor task failed: {}", e);
            }
        }

        // Stop storage to ensure all data is persisted
        {
            let mut storage = self.storage.lock().await;
            storage.stop().await;
            tracing::info!("Storage stopped - all data persisted");
        }
    }

    /// Initialize genesis block or checkpoint in storage.
    ///
    /// Called before creating managers so they can read the tip during construction.
    async fn initialize_genesis_block(
        config: &ClientConfig,
        start_from_height: Option<u32>,
        storage: &mut DiskStorageManager,
    ) -> Result<()> {
        // Check if we already have any headers in storage
        let current_tip = storage.get_tip_height().await;

        if current_tip.is_some() {
            // We already have headers, genesis block should be at height 0
            tracing::debug!("Headers already exist in storage, skipping genesis initialization");
            return Ok(());
        }

        // Check if we should use a checkpoint instead of genesis
        if let Some(start_height) = start_from_height {
            let checkpoint_manager = CheckpointManager::for_network(config.network);

            // Find the best checkpoint at or before the requested height
            if let Some(checkpoint) = checkpoint_manager.last_checkpoint_before_height(start_height)
            {
                tracing::info!(
                    "🚀 Starting sync from checkpoint at height {} instead of genesis (requested start height: {})",
                    checkpoint.height(),
                    start_height
                );

                storage
                    .store_headers_at_height(checkpoint.headers(), checkpoint.start_height())
                    .await?;

                tracing::info!(
                    "✅ Initialized from checkpoint at height {}, skipping {} headers",
                    checkpoint.height(),
                    checkpoint.start_height()
                );

                return Ok(());
            }
        }

        // Get the genesis block hash for this network
        let genesis_hash = config.network.known_genesis_block_hash();

        tracing::info!(
            "Initializing genesis block for network {:?}: {}",
            config.network,
            genesis_hash
        );

        let genesis_header = dashcore::blockdata::constants::genesis_block(config.network).header;

        // Verify the header produces the expected genesis hash
        let calculated_hash = genesis_header.block_hash();
        if calculated_hash != genesis_hash {
            return Err(SpvError::Config(format!(
                "Genesis header hash mismatch! Expected: {}, Calculated: {}",
                genesis_hash, calculated_hash
            )));
        }

        tracing::debug!("Using genesis block header with hash: {}", calculated_hash);

        // Store the genesis header at height 0
        storage
            .store_headers(&[crate::types::HashedBlockHeader::from(genesis_header)])
            .await
            .map_err(SpvError::Storage)?;

        // Verify it was stored correctly
        let stored_height = storage.get_tip_height().await;
        tracing::info!(
            "✅ Genesis block initialized at height 0, storage reports tip height: {:?}",
            stored_height
        );

        Ok(())
    }

    /// Load wallet data from storage.
    pub(super) async fn load_wallet_data(&self) -> Result<()> {
        tracing::info!("Loading wallet data from storage...");

        let _wallet = self.wallet.read().await;

        // The wallet implementation is responsible for managing its own persistent state
        // The SPV client will notify it of new blocks/transactions through the WalletInterface
        tracing::info!("Wallet data loading is handled by the wallet implementation");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::rescan::Seen;
    use crate::test_utils::{create_test_wallet, MockNetworkManager};
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::BlockHash;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::test_utils::{MockWalletState, MultiMockWallet};
    use key_wallet_manager::{WalletId, WalletManager};
    use std::collections::HashSet;
    use tempfile::TempDir;
    use test_case::test_case;

    type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager>;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// Following a fork drops the masternode lists built above it, so they stop
    /// answering for blocks that left the chain.
    #[tokio::test]
    async fn following_a_fork_drops_the_masternode_lists_above_it() {
        let temp_dir = TempDir::new().unwrap();
        let mut config =
            ClientConfig::mainnet().without_filters().with_storage_path(temp_dir.path());
        config.start_from_height = Some(2_500_000);
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");
        let fork = client.tip_header().await.expect("anchored at the checkpoint").height();

        let engine = client.masternode_list_engine().expect("masternodes are enabled");
        for height in [fork - 1, fork, fork + 1, fork + 2] {
            let list = MasternodeList::empty(BlockHash::dummy(height), height);
            engine.write().await.masternode_lists.insert(height, list);
        }

        client.truncate_chain_above(fork).await.expect("nothing refuses the fork");

        let heights: Vec<_> = engine.read().await.masternode_lists.keys().copied().collect();
        assert_eq!(heights, vec![fork - 1, fork]);
    }

    const TO: u32 = 40;

    /// A client on `config` and its wallet, which was persisted as synced to [`TO`].
    async fn client_with_synced_wallet(
        config: &ClientConfig,
    ) -> (TestClient, Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId) {
        let (wallet, wallet_id) = create_test_wallet(MNEMONIC, config.network);
        wallet.write().await.update_wallet_synced_height(&wallet_id, TO);
        let network = MockNetworkManager::new();
        let client =
            DashSpvClient::new(config.clone(), network, wallet.clone(), vec![]).await.unwrap();
        (client, wallet, wallet_id)
    }

    /// Correcting a filter header, also the first one, replaces it and drops what is above.
    /// The wallet is rewound at every start until the blocks were scanned again, whatever sync
    /// height it was persisted with, but not over what a run has finished.
    #[test_case(30; "above genesis")]
    #[test_case(0; "at genesis")]
    #[tokio::test]
    async fn a_corrected_filter_header_rewinds_the_wallet_until_the_rescan_is_done(height: u32) {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::regtest().with_storage_path(temp_dir.path());
        let filter_headers: Vec<_> = (1..=TO + 1).map(FilterHeader::dummy).collect();
        let right = FilterHeader::dummy(1_000);
        let rewound = height.saturating_sub(1);

        let (client, wallet, wallet_id) = client_with_synced_wallet(&config).await;
        let mut storage = client.storage.lock().await;
        storage.store_filter_headers_at_height(&filter_headers, 0).await.unwrap();
        for height in 0..=TO {
            storage.store_filter(height, &[1]).await.unwrap();
        }
        drop(storage);
        client.correct_filter_header(height, right).await.unwrap();

        let storage = client.storage.lock().await;
        assert_eq!(storage.get_filter_tip_height().await.unwrap(), Some(height));
        assert_eq!(storage.get_filter_header(height).await.unwrap(), Some(right));
        assert_eq!(storage.filter_start_height().await, None);
        drop(storage);
        client.run().await.unwrap();
        assert_eq!(wallet.read().await.wallet_synced_height(&wallet_id), rewound);

        // Scanned up to 35 in this run, which only the next update records.
        wallet.write().await.update_wallet_synced_height(&wallet_id, 35);
        client.update_rescans().await.unwrap();
        client.update_rescans().await.unwrap();
        client.stop().await;
        // A wipe of the chain data does not forget what is left to scan.
        client.clear_storage().await.unwrap();
        drop(client);

        for expected in [35, TO] {
            let (client, wallet, wallet_id) = client_with_synced_wallet(&config).await;
            client.run().await.unwrap();
            assert_eq!(wallet.read().await.wallet_synced_height(&wallet_id), expected);
            wallet.write().await.update_wallet_synced_height(&wallet_id, TO);
            client.update_rescans().await.unwrap();
            client.update_rescans().await.unwrap();
            client.stop().await;
        }
    }

    /// A wallet that was not loaded when the filters were corrected is rewound when it is, also
    /// if another one has finished by then, and once more when it is loaded again unfinished.
    #[tokio::test]
    async fn a_wallet_loaded_after_the_correction_scans_again_too() {
        let mut wallets = MultiMockWallet::new();
        let (early, late) = ([1; 32], [2; 32]);
        let mut seen = Seen::new();
        // As the host persisted it.
        let loaded = || MockWalletState {
            addresses: vec![],
            synced_height: 900,
            last_processed_height: 900,
            account_generation: 0,
        };
        wallets.insert_wallet(early, loaded());
        let mut rescans = Rescans::with_wrong_filters(None, 500, 900);
        rescans.update(&mut wallets, &mut seen);
        assert_eq!(wallets.wallet_synced_height(&early), 499);
        wallets.update_wallet_synced_height(&early, 1_000);
        rescans.update(&mut wallets, &mut seen);
        rescans.update(&mut wallets, &mut seen);
        assert!(rescans.unfinished().is_empty());

        wallets.insert_wallet(late, loaded());
        for _ in 0..2 {
            rescans.update(&mut wallets, &mut seen);
            assert_eq!(wallets.wallet_synced_height(&late), 499);
            assert_eq!(rescans.unfinished(), HashSet::from([late]));
            // Loaded again within an update, with what the host persisted. The platform wallet
            // goes on from the generation of the one before.
            wallets.insert_wallet(
                late,
                MockWalletState {
                    account_generation: wallets.wallet_account_generation(&late) + 1,
                    ..loaded()
                },
            );
        }
        rescans.update(&mut wallets, &mut seen);
        wallets.update_wallet_synced_height(&late, 900);
        rescans.update(&mut wallets, &mut seen);
        rescans.update(&mut wallets, &mut seen);
        assert!(rescans.unfinished().is_empty());
        assert_eq!(wallets.wallet_synced_height(&early), 1_000);

        // A later correction concerns both again, from its own height. Another start before any
        // block was scanned again does not end that, as the host still has the old height.
        let mut rescans = Rescans::with_wrong_filters(Some(rescans), 700, 1_000);
        for _ in 0..2 {
            rescans.update(&mut wallets, &mut Seen::new());
            assert_eq!(rescans.unfinished(), HashSet::from([early, late]));
            for wallet in [early, late] {
                assert_eq!(wallets.wallet_synced_height(&wallet), 699);
            }
        }
        wallets.insert_wallet(late, loaded());
        rescans.update(&mut wallets, &mut Seen::new());
        assert_eq!(wallets.wallet_synced_height(&late), 699);

        // One that was low at the correction can have scanned those blocks before too. That ends
        // only once it has scanned them all.
        let new = [3; 32];
        let low = MockWalletState {
            synced_height: 100,
            ..loaded()
        };
        wallets.insert_wallet(new, low);
        for scanned in [600, 800] {
            let mut seen = Seen::new();
            rescans.update(&mut wallets, &mut seen);
            wallets.update_wallet_synced_height(&new, scanned);
            for _ in 0..2 {
                rescans.update(&mut wallets, &mut seen);
            }
            assert!(rescans.unfinished().contains(&new));
        }
        wallets.insert_wallet(new, loaded());
        rescans.update(&mut wallets, &mut Seen::new());
        assert_eq!(wallets.wallet_synced_height(&new), 800);
    }
}
