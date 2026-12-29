//! Client lifecycle management.
//!
//! This module contains:
//! - Constructor (`new`)
//! - Shutdown logic (`stop`)
//! - Sync initiation (`start_sync`)
//! - Wallet data loading

use super::chain::{lowest_known_birth, ChainHostSetup, MnNet, SpvChainHost, SubKind};
use super::chain_mode::{ChainMode, ChainRun};
use super::core::SyncLoop;
use super::core::SyncManagers;
use super::{ClientConfig, DashSpvClient, EventHandler, SpvFailStop};
use crate::chain::checkpoints::CheckpointManager;
use crate::error::{Result, SpvError};
use crate::network::NetworkManager;
use crate::storage::{DiskStorageManager, SpvStore, StorageManager};
use crate::sync::{
    BlockHeadersManager, BlocksManager, ChainLockManager, FilterHeadersManager, FiltersManager,
    InstantSendManager, Managers, MasternodesManager, MempoolManager, SyncCoordinator,
};
use key_wallet_manager::WalletInterface;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use dash_chain::StaticSporks;
use dash_params::ChainSetup;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, RwLock};

/// Builds the client's network once its store is open (PLAN-r3 §2.9).
pub trait NetworkFactory<N> {
    /// The network on the client's `store`, runtime and fail-stop.
    fn build(
        self,
        config: &ClientConfig,
        store: SpvStore,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
    ) -> impl Future<Output = Result<N>> + Send;
}

/// A network built before the client.
pub struct Prebuilt<N>(pub N);

impl<N: Send> NetworkFactory<N> for Prebuilt<N> {
    async fn build(
        self,
        _: &ClientConfig,
        _: SpvStore,
        _: Handle,
        _: Arc<SpvFailStop>,
    ) -> Result<N> {
        Ok(self.0)
    }
}

impl<W: WalletInterface> DashSpvClient<W> {
    /// A client on the router, built on the client's store (PLAN-r3 §2.9).
    pub async fn with_router(
        config: ClientConfig,
        deps: crate::network::RouterDeps,
        wallet: Arc<RwLock<W>>,
        event_handlers: Vec<Arc<dyn EventHandler>>,
    ) -> Result<Self> {
        Self::new_with(config, deps, wallet, event_handlers).await
    }
}

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// Create a new SPV client with the given configuration, network and wallet.
    pub async fn new(
        config: ClientConfig,
        network: N,
        wallet: Arc<RwLock<W>>,
        event_handlers: Vec<Arc<dyn EventHandler>>,
    ) -> Result<Self> {
        Self::new_with(config, Prebuilt(network), wallet, event_handlers).await
    }

    /// As [`new`](Self::new), with the network built by `factory` on the client's store.
    pub async fn new_with(
        config: ClientConfig,
        factory: impl NetworkFactory<N>,
        wallet: Arc<RwLock<W>>,
        event_handlers: Vec<Arc<dyn EventHandler>>,
    ) -> Result<Self> {
        tracing::info!("{}", crate::version_info());

        // Detect and self-test the X11 backends before anything hashes, whatever the log
        // filter, and make a fallback visible (DEC-61).
        let x11 = dash_x11::init();
        if dash_consensus::hash::X11_BY_ARM_AES {
            tracing::info!("Using base-sdk's X11 implementation with ARM's AES");
        } else {
            tracing::info!("Using the dash-x11 {x11} X11 implementation");
        }
        if x11.fell_back() {
            tracing::warn!("X11 is slower than it should be, a faster implementation failed its self-test: {x11}");
        }

        // Validate configuration
        config.validate().map_err(SpvError::Config)?;
        let llmq_config = super::llmq::llmq_config(&config)?;
        let chain_setup = Arc::clone(llmq_config.params_arc());
        let sporks = chain_sporks(&config, &chain_setup);
        config.apply_global_overrides().map_err(SpvError::Config)?;
        // No chain row is written here: the first run's chain host open writes the anchor (Q-8).
        // A router client's network writes its own rows (DEC-3065 Q2 (a)).
        let fail_stop = SpvFailStop::shared();
        let storage =
            DiskStorageManager::new(&config).await?.with_fail_stop(Arc::clone(&fail_stop));
        let rt = Handle::current();
        let network = factory.build(&config, storage.spv_store(), rt, fail_stop.clone()).await?;

        // Report the progress of the data already in storage before the first run.
        let mut stored = ChainMode::Headers(storage.block_headers());
        let managers = Self::build_managers(&config, &storage, &wallet, &sporks, &mut stored).await;
        if managers.is_err() {
            let _ = network.shutdown().await;
        }
        let initial_progress = managers?.progress();

        // Wrap storage in Arc<Mutex>
        let storage = Arc::new(Mutex::new(storage));
        let masternodes = config.enable_masternodes.then(Arc::default);

        let client = Self {
            config: Arc::new(RwLock::new(config)),
            llmq_config,
            chain_setup,
            fail_stop,
            sporks,
            network: Arc::new(network),
            storage,
            wallet,
            masternodes,
            sync_coordinator: Arc::new(Mutex::new(SyncCoordinator::new(initial_progress.clone()))),
            sync_loop: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            detached_tasks: Arc::default(),
            late_header_task: Arc::default(),
            chain_gens: Default::default(),
            event_handlers: Arc::new(event_handlers),
            open_check: Arc::default(),
            #[cfg(test)]
            mn_probe: Arc::default(),
            #[cfg(any(test, feature = "test-utils"))]
            legacy_opens: Arc::default(),
            #[cfg(any(test, feature = "test-utils"))]
            test_hooks: Arc::default(),
        };

        // Load wallet data from storage
        let loaded = client.load_wallet_data().await;
        if loaded.is_err() {
            let _ = client.network.shutdown().await;
        }
        loaded?;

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
    /// the network minimum unless the config has its own: no HD/BIP39 wallet can predate
    /// mainnet's activation height, so a low or zero birth height must never drag mainnet sync
    /// below it. Without a minimum, a birth height of zero gives way to the lowest one above it.
    async fn resolve_start_height(config: &ClientConfig, wallet: &RwLock<W>) -> Option<u32> {
        match config.start_from_height {
            Some(height) => Some(height),
            None => {
                let wallet = wallet.read().await;
                let birth_height = wallet.earliest_required_height().await;
                let start = birth_height.max(config.birth_floor());
                (start > 0).then_some(start).or_else(|| lowest_known_birth(&*wallet))
            }
        }
    }

    /// Build the sync managers enabled by `config` on top of `storage`, each with its chain
    /// input from `mode`.
    async fn build_managers(
        config: &ClientConfig,
        storage: &DiskStorageManager,
        wallet: &Arc<RwLock<W>>,
        sporks: &Arc<StaticSporks>,
        mode: &mut ChainMode,
    ) -> Result<SyncManagers<W>> {
        let mut managers: SyncManagers<W> = Managers::default();

        let checkpoint_manager = CheckpointManager::for_network(config.network);
        managers.block_headers = Some(
            BlockHeadersManager::new(
                storage.block_headers(),
                storage.metadata(),
                checkpoint_manager,
            )
            .await?
            .with_chain(mode.chain_io()?),
        );

        if config.enable_filters {
            managers.filter_headers = Some(
                FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                    .await?
                    .with_chain(mode.subscribe(SubKind::FilterHeaders)),
            );
            let filters = FiltersManager::new(
                wallet.clone(),
                storage.block_headers(),
                storage.filter_headers(),
                storage.filters(),
            )
            .await?
            .with_chain(mode.filters_chain());
            // One applied set for both, under its lock order: the set, then the wallets (Q-1).
            let applied = filters.applied.clone();
            managers.blocks = Some(
                BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks())
                    .await
                    .with_chain(mode.subscribe(SubKind::Blocks).map(|sub| (sub, applied))),
            );
            managers.filters = Some(filters);
        }

        // Build masternode manager if enabled. On a chain the masternode sync is dash-mnlist's:
        // the manager routes its replies, and the lock managers wait for its owner. Without a
        // route the managers only report progress.
        if config.enable_masternodes {
            let route = mode.mn_route();
            let masternodes = MasternodesManager::new(&*storage.block_headers()).await;
            managers.masternode = Some(match route.clone() {
                Some(route) => masternodes.with_route(route),
                None => masternodes,
            });
            let mut chainlock =
                ChainLockManager::new_with_sporks(storage.metadata(), sporks.clone()).await;
            if let ChainMode::Chain(run) = mode {
                if let Some(mn) = &mut run.mn {
                    mn.restored = Some(chainlock.restore_signal());
                    chainlock.set_verified_sender(mn.verified.clone());
                }
            }
            if let Some(fail) = mode.fail_stop() {
                chainlock = chainlock.with_fail_stop(fail);
            }
            let instantsend = InstantSendManager::new();
            let (chainlock, instantsend) = match &route {
                Some(route) => (
                    chainlock
                        .with_seam(route.seam())
                        .with_chain(mode.subscribe(SubKind::ChainLocks)),
                    instantsend.with_seam(route.seam()),
                ),
                None => (chainlock, instantsend),
            };
            managers.chainlock = Some(chainlock);
            if super::config::chainlocks_enabled_from_default(config) {
                tracing::info!("ChainLocks assumed enabled because sporks are not tracked");
            }
            managers.instantsend = Some(instantsend);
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
    pub(super) async fn build_sync_managers(
        &self,
        config: &ClientConfig,
        mode: &mut ChainMode,
    ) -> Result<SyncManagers<W>> {
        let storage = self.storage.lock().await;
        let mut managers =
            Self::build_managers(config, &storage, &self.wallet, &self.sporks, mode).await?;
        if let Some(filters) = managers.filters.as_mut() {
            filters.open_check = Some(Arc::clone(&self.open_check));
        }
        Ok(managers)
    }

    /// Opens the store's header chain for a run: the store's only header writer (DEC-2394).
    /// With masternodes on, the initial sync's driver runs on it, its requests sent on the
    /// client's network.
    pub(super) async fn open_chain(&self, config: &ClientConfig) -> Result<ChainRun> {
        let birth = Self::resolve_start_height(config, &self.wallet).await;
        let fail = Arc::clone(&self.fail_stop);
        let llmq = Arc::clone(&self.llmq_config);
        let setup = ChainHostSetup {
            #[cfg(test)]
            mn_probe: Some(self.mn_probe.clone()),
            #[cfg(any(test, feature = "test-utils"))]
            legacy_opens: Arc::clone(&self.legacy_opens),
            gens: self.chain_gens.clone(),
            ..ChainHostSetup::new(config.clone(), llmq, birth, fail, Arc::clone(&self.sporks))
        };
        #[cfg(any(test, feature = "test-utils"))]
        let setup = match self.test_hooks.packs.lock().clone() {
            Some(packs) => ChainHostSetup {
                packs,
                ..setup
            },
            None => setup,
        };
        let store = self.storage.lock().await.spv_store();
        let mut host = SpvChainHost::open(store.clone(), setup.clone()).await?;
        let net = MnNet {
            network: self.network.clone(),
            clock: Arc::clone(&config.clock),
            #[cfg(any(test, feature = "test-utils"))]
            log: self.test_hooks.mn_log.lock().clone(),
            #[cfg(any(test, feature = "test-utils"))]
            tie: None,
        };
        let mn = match config.enable_masternodes {
            true => host.drive_run(store, setup, net).map(Box::new),
            false => None,
        };
        let (fail, late) = (Arc::clone(&self.fail_stop), Arc::clone(&self.late_header_task));
        Ok(ChainRun::new(host, mn, fail, late))
    }

    /// Whether a lagged ChainLock dispatch resyncs a chainlock: while `config` runs a ChainLock
    /// manager with ChainLocks on, so it can emit chainlocks.
    pub(super) fn chain_lock_resync_on(config: &ClientConfig) -> bool {
        config.enable_masternodes && effective_chainlocks_enabled(config)
    }

    /// Start the sync managers, the network and the storage worker.
    pub(super) async fn start_sync(
        &self,
        config: &ClientConfig,
        mode: &mut ChainMode,
    ) -> Result<()> {
        let managers = self.build_sync_managers(config, mode).await?;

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

    /// Stop the SPV client, which can run again. Returns once nothing the client started writes to
    /// its storage any more, unless a storage job outlived the stop's wait or the header task
    /// outlived its 30 s bound. The router keeps the storage directory open for the next run: it
    /// opens again after [`shutdown`](Self::shutdown), once no clone of the client is left. A
    /// failed stop is logged; [`try_stop`](Self::try_stop) returns it.
    pub async fn stop(&self) {
        if let Err(e) = self.try_stop().await {
            tracing::error!("Stopping the client: {e}");
        }
    }

    /// Stops the client, then shuts its network down for good and awaits its final saves
    /// (PLAN-r3 §2.9), returning a failed stop, else a failed final save. A client that never ran
    /// only does the latter. A network without final saves, as the legacy one, is stopped again.
    pub async fn shutdown(self) -> Result<()> {
        let stopped = self.try_stop().await;
        let shut = self.network.shutdown().await;
        stopped.and(shut.map_err(SpvError::Storage))
    }

    /// Stop the SPV client, returning a failed storage stop; the client is stopped either way.
    /// After a failed flush, what was stored since the last flush may be lost. After
    /// [`StopTimedOut`](crate::error::StorageError::StopTimedOut) the flush ran, but a storage
    /// job still holds the data directory: don't reopen or delete it until the job has ended.
    /// That job's write lands after the flush and may be lost.
    ///
    /// After [`HeaderTaskStopTimedOut`](crate::error::SyncError::HeaderTaskStopTimedOut) the
    /// header task did not end within 30 s and may still write: the fail-stop is tripped and the
    /// storage drain is skipped, so what was stored since the last flush may be lost.
    /// `clear_storage` fails the same way, with nothing cleared, until the task has ended. A later
    /// `try_stop` runs the skipped drain once it has.
    ///
    /// With masternodes on, an error the masternode sync's stop finds (its owner's fault, or its
    /// driver's) has tripped the fail-stop, and the stop returns it after the storage drain. One
    /// of them while the client runs instead ends the run, as any fail-stop does: it goes to
    /// `on_fail_stop` and the client stops itself.
    ///
    /// A fail-stop tripped during this stop, as by a header step, a sync manager or the router's
    /// last write, reaches `on_fail_stop` only at the next `run`. When nothing above failed the
    /// stop, it returns that fail-stop as [`FailStopped`](SpvError::FailStopped), after the
    /// storage drain. So `Ok` from the stop that ended a running client means that no fail-stop had
    /// tripped by its last step without `on_fail_stop` being told. The next `run` reports a later
    /// one, as a caller's own through [`fail_stop`](Self::fail_stop). A stop that finds the client
    /// stopped returns none: `fail_stop` has the first cause.
    pub async fn try_stop(&self) -> Result<()> {
        let mut sync_loop = self.sync_loop.lock().await;
        let stopped = self.stop_current(&mut sync_loop).await;
        drop(sync_loop);

        self.detached_tasks.wait().await;
        stopped
    }

    /// Stops the loop in `sync_loop`, or runs the drain an earlier stop skipped. The caller holds
    /// the lock.
    pub(super) async fn stop_current(&self, sync_loop: &mut Option<SyncLoop>) -> Result<()> {
        match sync_loop.take() {
            Some(running) => self.stop_locked(running).await,
            None => self.drain_after_late_header_task().await,
        }
    }

    /// Clears the storage of a stopped client and what was read from it. The caller holds the
    /// lock on `sync_loop`.
    pub(super) async fn wipe_locked(&self) -> Result<()> {
        self.network.reset_addresses().await;
        self.storage.lock().await.clear().await?;
        if let Some(masternodes) = &self.masternodes {
            masternodes.clear();
        }
        self.sync_coordinator.lock().await.reset_progress();
        Ok(())
    }

    /// The storage drain a timed-out stop skipped, once its header task has ended.
    async fn drain_after_late_header_task(&self) -> Result<()> {
        if self.late_header_task.wait().await? {
            self.storage.lock().await.try_stop().await?;
        }
        Ok(())
    }

    /// Stop the client if its sync loop `loop_id` failed. A loop that was
    /// stopped or replaced by a later `run` in the meantime is left alone.
    pub(super) async fn stop_failed(&self, loop_id: u64) {
        let mut sync_loop = self.sync_loop.lock().await;
        if let Some(failed) = sync_loop.take_if(|running| running.id == loop_id) {
            if let Err(e) = self.stop_locked(failed).await {
                tracing::error!("Stopping the failed client: {e}");
            }
        }
    }

    /// Stop `sync_loop` and everything it drives, returning a failed storage flush, else a
    /// fail-stop the handlers have not been told of. The caller holds the lock.
    pub(super) async fn stop_locked(
        &self,
        SyncLoop {
            id: _,
            task,
            shutdown,
            monitors,
            monitor_shutdown,
            mut chain,
        }: SyncLoop,
    ) -> Result<()> {
        // Stop the sync loop before tearing anything down so it cannot lock the
        // sync coordinator again. This prevents a tick from racing against the
        // shutdown below.
        self.running.store(false, Ordering::Release);
        shutdown.cancel();
        if let Err(e) = task.await {
            tracing::warn!("Sync loop task failed: {}", e);
        }

        // So a header step parked on a subscriber's pump returns (Q3).
        chain.stop_subscribers();

        // The masternode sync before the managers, so the lock arms close on the owner's
        // dropped sender, and its `sync_wal` before the storage stop.
        let masternodes_stopped = chain.stop_masternodes().await;

        // Shut down sync coordinator: signals cancellation and waits for manager
        // tasks to drain before we tear down the network and storage layers.
        if let Err(e) = self.sync_coordinator.lock().await.shutdown().await {
            tracing::warn!("Error shutting down sync coordinator: {}", e);
        }

        // Nothing writes the store after the header task. If it may still write, the stop
        // fails after the network and monitors, with no storage drain.
        let chain_stopped = chain.stop().await;

        // Stop the network
        self.network.stop().await;

        // Only now, so the handlers hear the peers the network just dropped.
        monitor_shutdown.cancel();
        for monitor in monitors {
            if let Err(e) = monitor.await {
                tracing::warn!("Event monitor task failed: {}", e);
            }
        }

        chain_stopped?;

        // Stop storage to ensure all data is persisted
        self.storage.lock().await.try_stop().await?;
        tracing::info!("Storage stopped - all data persisted");
        masternodes_stopped?;

        match self.fail_stop.cause() {
            Some(cause) if !self.fail_stop.reported() => Err(SpvError::FailStopped(cause)),
            _ => Ok(()),
        }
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

/// The client's one SPORK_19 instance (PLAN-r1 §2.2.4): `config`'s effective setting,
/// hard-wired on for mainnet.
pub(crate) fn chain_sporks(config: &ClientConfig, setup: &ChainSetup) -> Arc<StaticSporks> {
    Arc::new(StaticSporks::for_network(setup, Some(effective_chainlocks_enabled(config))))
}

pub(crate) fn effective_chainlocks_enabled(config: &ClientConfig) -> bool {
    if config.network == dashcore::Network::Mainnet {
        true
    } else {
        config
            .chainlocks_enabled
            .or_else(|| super::default_chainlocks_enabled(config.network))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::event_handler::{resync_chain_lock, ChainView};
    use crate::network::InboundMessage;
    use crate::storage::MetadataStorage;
    use crate::sync::{SyncEvent, SyncManager};
    use crate::test_utils::MockNetworkManager;
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::ephemerealdata::chain_lock::ChainLock;
    use dashcore::network::message::NetworkMessage;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use tempfile::TempDir;

    #[tokio::test]
    async fn chainlock_switch_uses_client_manager_wiring() {
        async fn outcome(config: ClientConfig) -> bool {
            let dir = TempDir::new().unwrap();
            let config = config.without_filters().with_storage_path(dir.path());
            let wallet =
                Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
            let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
                .await
                .unwrap();
            let config = client.config.read().await.clone();
            let mut mode = ChainMode::Headers(client.storage.lock().await.block_headers());
            let mut managers = client.build_sync_managers(&config, &mut mode).await.unwrap();
            let manager = managers.chainlock.as_mut().unwrap();
            let network: Arc<dyn NetworkManager> = client.network.clone();
            manager
                .handle_sync_event(
                    &SyncEvent::MasternodeStateUpdated {
                        height: 0,
                    },
                    &network,
                )
                .await
                .unwrap();
            let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 0);
            let msg = InboundMessage::new(NetworkMessage::CLSig(ChainLock {
                block_height: 100,
                block_hash: dashcore::BlockHash::all_zeros(),
                signature: BLSSignature::from([0; 96]),
            }));
            let events = manager
                .handle_message(peer.clone(), msg.with_sender(peer), &network)
                .await
                .unwrap();
            !events.is_empty()
        }

        assert!(!outcome(ClientConfig::testnet().with_chainlocks_enabled(Some(false))).await);
        assert!(outcome(ClientConfig::testnet()).await);
        assert!(!outcome(ClientConfig::regtest()).await);
        assert!(outcome(ClientConfig::regtest().with_chainlocks_enabled(Some(true))).await);
        assert!(outcome(ClientConfig::mainnet().with_chainlocks_enabled(Some(false))).await);
    }

    /// A lagged ChainLock dispatch resyncs a chainlock only where a ChainLock manager with
    /// ChainLocks on runs, the only source of the chainlocks it applies.
    #[test]
    fn chain_lock_resync_runs_only_with_chain_locks_on() {
        type Client = DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager>;
        let on = |config: ClientConfig| Client::chain_lock_resync_on(&config);

        assert!(!on(ClientConfig::testnet().with_chainlocks_enabled(Some(false))));
        assert!(on(ClientConfig::testnet()));
        assert!(!on(ClientConfig::regtest()));
        assert!(on(ClientConfig::regtest().with_chainlocks_enabled(Some(true))));
        assert!(!on(ClientConfig::regtest()
            .with_chainlocks_enabled(Some(true))
            .without_masternodes()));
        assert!(on(ClientConfig::mainnet().with_chainlocks_enabled(Some(false))));
        assert!(!on(ClientConfig::testnet().without_masternodes()));
    }

    /// Without a masternode route a lagged ChainLock dispatch resyncs no lock, though the
    /// metadata row holds one.
    #[tokio::test]
    async fn without_a_masternode_route_there_is_no_chain_lock_resync() {
        let lock = ChainLock {
            block_height: 100,
            block_hash: dashcore::BlockHash::all_zeros(),
            signature: BLSSignature::from([0; 96]),
        };
        for chain in [false, true] {
            let dir = TempDir::new().unwrap();
            let client = plain_client(&dir).await;
            let config = client.config.read().await.clone();
            let metadata = client.storage.lock().await.metadata();
            let bytes = serde_json::to_vec(&lock).unwrap();
            let key = crate::sync::BEST_CHAINLOCK_METADATA_STORAGE_KEY;
            metadata.write().await.store_metadata(key, &bytes).await.unwrap();
            let mode = if chain {
                ChainMode::Chain(client.open_chain(&config).await.unwrap())
            } else {
                ChainMode::Headers(client.storage.lock().await.block_headers())
            };
            assert!(mode.mn_route().is_none());
            let resync = mode.chain_lock_resync(true);
            assert!(resync.is_none(), "chain {chain}");
            assert_eq!(resync_chain_lock("test", resync.as_ref()).await, None);
            mode.stop().await.unwrap();
        }
    }

    /// A regtest client with no masternodes, on a fresh store.
    async fn plain_client(
        dir: &TempDir,
    ) -> DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager> {
        let config = ClientConfig::regtest().without_masternodes().with_storage_path(dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![]).await.unwrap()
    }

    /// DEC-2317: one `ChainMode` builds both the ChainLock dispatch's view and the filters
    /// manager's checkpoints, so neither follows the chain without the other.
    #[tokio::test]
    async fn one_switch_builds_the_dispatch_view_and_the_filters_checkpoints_together() {
        for chain in [false, true] {
            let dir = TempDir::new().unwrap();
            let client = plain_client(&dir).await;
            let config = client.config.read().await.clone();
            let mut mode = if chain {
                ChainMode::Chain(client.open_chain(&config).await.unwrap())
            } else {
                ChainMode::Headers(client.storage.lock().await.block_headers())
            };
            let view = mode.dispatch_view();
            let managers = client.build_sync_managers(&config, &mut mode).await.unwrap();
            let follows = managers.filters.as_ref().expect("filters on").follows_chain();
            assert_eq!(
                (matches!(view, ChainView::Chain(_)), follows),
                (chain, chain),
                "the dispatch view and the filters checkpoints, chain {chain}"
            );
            drop(managers);
            mode.stop().await.unwrap();
        }
    }

    /// Q-1: the client's blocks manager applies blocks under the filters manager's applied set,
    /// so neither applies a block the other has.
    #[tokio::test]
    async fn the_blocks_manager_shares_the_filters_managers_applied_set() {
        let dir = TempDir::new().unwrap();
        let client = plain_client(&dir).await;
        let config = client.config.read().await.clone();
        let mut mode = ChainMode::Chain(client.open_chain(&config).await.unwrap());
        let managers = client.build_sync_managers(&config, &mut mode).await.unwrap();
        let filters = managers.filters.as_ref().unwrap().applied.clone();
        let blocks = managers.blocks.as_ref().unwrap().applied.clone().expect("a chain");
        assert!(Arc::ptr_eq(&filters, &blocks));
        drop(managers);
        mode.stop().await.unwrap();
    }
}
