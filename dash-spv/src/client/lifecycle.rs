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
use super::{ClientConfig, DashSpvClient, EventHandler};
use crate::chain::checkpoints::CheckpointManager;
use crate::error::{Result, SpvError, StorageError};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::{
    BlockHeaderStorage, DiskStorageManager, PersistentBlockHeaderStorage, StorageManager,
};
use crate::sync::{
    BlockHeadersManager, BlocksManager, ChainLockManager, FilterHeadersManager, FiltersManager,
    InstantSendManager, Managers, MasternodesManager, MempoolManager, SyncCoordinator, SyncEvent,
};
use dashcore::network::constants::NetworkExt;
use key_wallet_manager::WalletInterface;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;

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

        let masternode_engine = {
            if config.enable_masternodes {
                Some(storage.masternodes().read().await.engine())
            } else {
                None
            }
        };

        // Report the progress of the data already in storage before the first run.
        let managers = Self::open_managers(
            &config,
            &mut storage,
            &wallet,
            masternode_engine.as_ref(),
            &event_handlers,
        )
        .await?;
        let initial_progress = managers.progress();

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

    /// Writes the genesis or checkpoint header if `storage` has none, then builds the sync
    /// managers on it. Corruption met while building them is reported to `event_handlers`, wipes
    /// `storage` and builds them again.
    async fn open_managers(
        config: &ClientConfig,
        storage: &mut DiskStorageManager,
        wallet: &Arc<RwLock<W>>,
        masternode_engine: Option<&Arc<RwLock<MasternodeListEngine<PersistentBlockHeaderStorage>>>>,
        event_handlers: &[Arc<dyn EventHandler>],
    ) -> Result<SyncManagers<W>> {
        let start_from_height = Self::resolve_start_height(config, wallet).await;
        Self::initialize_genesis_block(config, start_from_height, storage).await?;
        match Self::build_managers(config, storage, wallet, masternode_engine).await {
            Err(SpvError::Storage(StorageError::Corruption(e))) => {
                tracing::warn!("Storage corrupted, wiping it and syncing again: {}", e);
                // Not sent on the sync event bus: a running sync loop would wipe it again.
                let event = SyncEvent::StorageCorrupted {
                    error: e,
                };
                for handler in event_handlers {
                    handler.on_sync_event(&event);
                }
                storage.clear().await?;
                Self::initialize_genesis_block(config, start_from_height, storage).await?;
                Self::build_managers(config, storage, wallet, masternode_engine).await
            }
            managers => managers,
        }
    }

    /// Build the sync managers enabled by `config` on top of `storage`.
    async fn build_managers(
        config: &ClientConfig,
        storage: &DiskStorageManager,
        wallet: &Arc<RwLock<W>>,
        masternode_engine: Option<&Arc<RwLock<MasternodeListEngine<PersistentBlockHeaderStorage>>>>,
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
                    .await?,
            );
            managers.filters = Some(
                FiltersManager::new(
                    wallet.clone(),
                    storage.block_headers(),
                    storage.filter_headers(),
                    storage.filters(),
                    config.sync_floor(),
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
                .await?,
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
        Self::open_managers(
            &config,
            &mut storage,
            &self.wallet,
            self.masternode_engine.as_ref(),
            &self.event_handlers,
        )
        .await
    }

    /// Start the sync managers, the network and the storage worker.
    pub(super) async fn start_sync(&self) -> Result<()> {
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

        self.join_detached_tasks().await;
    }

    /// Clears the storage and progress of a stopped client. The caller holds the lock on `sync_loop`.
    pub(super) async fn wipe_locked(&self) -> Result<()> {
        self.storage.lock().await.clear().await?;
        self.sync_coordinator.lock().await.reset_progress();
        Ok(())
    }

    /// Waits for detached tasks. They lock `sync_loop`, so the caller must release it first.
    pub(super) async fn join_detached_tasks(&self) {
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
            self.wipe_locked().await?;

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
    use crate::network::NetworkEvent;
    use crate::storage::StorageManager;
    use crate::test_utils::{
        corrupt_header_tip, test_socket_address, MockNetworkManager, TestEventHandler,
    };
    use crate::types::HashedBlockHeader;
    use crate::EventHandler;
    use dashcore::network::message::NetworkMessage;
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::{BlockHash, Header};
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use std::fs;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::time::{sleep, timeout};

    #[derive(Default)]
    struct Errors(Mutex<Vec<String>>);

    impl EventHandler for Errors {
        fn on_error(&self, error: &str) {
            self.0.try_lock().unwrap().push(error.to_string());
        }
    }

    /// A manager that can't store stops the client, which reports it once and keeps the storage.
    /// Run again when the storage can be written, it stores the rest of the batch. One that can't
    /// read stops the client as well.
    #[tokio::test]
    async fn a_failed_write_or_read_stops_the_client() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::regtest()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let errors = Arc::new(Errors::default());
        let client =
            DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![errors.clone()])
                .await
                .expect("client construction must succeed");

        // The new headers reach into a third segment, so one of the two in memory has to be saved.
        let genesis = client.tip_header().await.unwrap().expect("the genesis block is stored");
        let chain = Header::dummy_chain(20_005, *genesis.hash());
        let stored: Vec<_> = chain[..19_990].iter().map(HashedBlockHeader::from).collect();
        client.storage.lock().await.store_headers(&stored).await.unwrap();
        // A file in place of the folder makes every save fail.
        let folder = temp_dir.path().join("block_headers");
        fs::write(&folder, []).unwrap();

        for writable in [false, true] {
            if writable {
                fs::remove_file(&folder).unwrap();
                client.network.clear_sent().await;
                client.network.release_requests_in_play().await;
            }
            client.run().await.unwrap();
            let peers = NetworkEvent::PeersUpdated {
                addresses: vec![test_socket_address(1)],
                best_height: 20_005,
            };
            client.network.emit_event(peers).await;
            let synced = async {
                while client.network.sent_messages().await.is_empty() {
                    sleep(Duration::from_millis(10)).await;
                }
                let headers = NetworkMessage::Headers(chain[19_990..].to_vec());
                client.network.inject(test_socket_address(1), headers).await;
                while client.is_running()
                    && client.tip_header().await.ok().flatten().map(|tip| tip.height())
                        != Some(20_005)
                {
                    sleep(Duration::from_millis(10)).await;
                }
            };
            timeout(Duration::from_secs(20), synced).await.expect("stored or stopped");

            assert_eq!(client.is_running(), writable);
            let expected = if writable {
                20_005
            } else {
                19_990
            };
            let tip = client.tip_header().await.unwrap().expect("the storage is kept").height();
            assert_eq!(tip, expected);
        }

        // The newest header comes again and is checked against the ones before it. The older of them
        // are in the second segment, which leaves the memory. A folder in place of its file makes
        // the read fail.
        assert!(client.header_at(0).await.unwrap().is_some());
        let segment = folder.join("segment_000001.dat");
        fs::remove_file(&segment).unwrap();
        fs::create_dir(&segment).unwrap();
        let headers = NetworkMessage::Headers(chain[20_004..].to_vec());
        client.network.inject(test_socket_address(1), headers).await;
        let stopped = async {
            while client.is_running() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(20), stopped).await.expect("stopped");
        client.stop().await;
        let errors = errors.0.lock().await;
        let [write, read] = &errors[..] else {
            panic!("two errors: {errors:?}");
        };
        assert!(write.contains("Write failed") && read.contains("IO error"), "{errors:?}");
    }

    /// A storage corruption met while building the sync managers on a run is reported and wipes
    /// the storage, so the client still starts.
    #[tokio::test]
    async fn a_corruption_met_building_the_managers_wipes_the_storage() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::regtest().without_filters().with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let handler = Arc::new(TestEventHandler::new());
        let mut events = handler.subscribe_sync_events();
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![handler])
            .await
            .expect("client construction must succeed");
        let headers = client.storage.lock().await.block_headers();
        corrupt_header_tip(&mut *headers.write().await, temp_dir.path()).await;

        client.build_sync_managers().await.expect("building the managers on a run must succeed");

        assert_eq!(client.tip_header().await.unwrap().map(|tip| tip.height()), Some(0));
        assert!(matches!(events.try_recv(), Ok(SyncEvent::StorageCorrupted { .. })));
    }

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
        let fork = client.tip_header().await.unwrap().expect("anchored at the checkpoint").height();

        let engine = client.masternode_list_engine().expect("masternodes are enabled");
        for height in [fork - 1, fork, fork + 1, fork + 2] {
            let list = MasternodeList::empty(BlockHash::dummy(height), height);
            engine.write().await.masternode_lists.insert(height, list);
        }

        client.truncate_chain_above(fork).await.expect("nothing refuses the fork");

        let heights: Vec<_> = engine.read().await.masternode_lists.keys().copied().collect();
        assert_eq!(heights, vec![fork - 1, fork]);
    }
}
