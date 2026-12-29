//! Core DashSpvClient struct definition and simple accessor methods.
//!
//! This module contains:
//! - The main `DashSpvClient` struct definition
//! - Simple getters for wallet and network
//! - State and header queries (is_running, tip_header, header_at, header_height)
//! - clear_storage
//! - Configuration updates

use dash_mnlist::LlmqConfig;
use dash_params::ChainSetup;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::chain::WalletOpenCheck;
use super::chain_mode::ChainMode;
use super::SpvFailStop;
use super::{effective_chainlocks_enabled, ClientConfig};
use crate::error::{Result, SpvError, StorageResult};
use crate::network::NetworkManager;
use crate::storage::{
    BlockHeaderStorage, BlockHeaderTip, BlockStorage, DiskStorageManager, HeaderReader,
    PersistentBlockHeaderStorage, PersistentBlockStorage, PersistentFilterHeaderStorage,
    PersistentFilterStorage, PersistentMetadataStorage, StorageManager,
};
use crate::sync::{Managers, SyncCoordinator};
use crate::types::{HashedBlock, HashedBlockHeader, HeaderInfo, ProcessedTip};
use key_wallet_manager::WalletInterface;

pub(super) type SyncManagers<W> = Managers<
    PersistentBlockHeaderStorage,
    PersistentFilterHeaderStorage,
    PersistentFilterStorage,
    PersistentBlockStorage,
    PersistentMetadataStorage,
    W,
>;

/// The tasks a client detached, as a count: a loop that ends spawns one without waiting for a
/// stop that waits for the others.
#[derive(Default)]
pub(super) struct DetachedTasks(watch::Sender<usize>);

struct DetachedTask(Arc<DetachedTasks>);

impl DetachedTasks {
    pub(super) fn spawn(self: &Arc<Self>, task: impl Future<Output = ()> + Send + 'static) {
        self.0.send_modify(|running| *running += 1);
        let running = DetachedTask(Arc::clone(self));
        tokio::spawn(async move {
            let _running = running;
            task.await;
        });
    }

    /// Waits until none runs. They lock `sync_loop`, so the caller must release it first.
    pub(super) async fn wait(&self) {
        let _ = self.0.subscribe().wait_for(|running| *running == 0).await;
    }
}

impl Drop for DetachedTask {
    fn drop(&mut self) {
        if std::thread::panicking() {
            tracing::warn!("Detached client task failed");
        }
        self.0 .0.send_modify(|running| *running -= 1);
    }
}

/// Main Dash SPV client with generic trait-based architecture.
///
/// # Generic Design Philosophy
///
/// This struct uses two generic parameters (`W`, `N`) instead of concrete types or
/// trait objects. This design choice provides significant benefits for a library:
///
/// ## Benefits of Generic Architecture
///
/// ### 1. **Zero-Cost Abstraction** ⚡
/// - No runtime overhead from virtual dispatch (vtables)
/// - Compiler can fully inline and optimize across trait boundaries
/// - Critical for a wallet library where performance matters
///
/// ### 2. **Compile-Time Type Safety** ✅
/// - Errors caught at compile time, not runtime
/// - No possibility of trait object casting errors
/// - Strong guarantees about component compatibility
///
/// ### 3. **Library Flexibility** 🔌
/// - Users can plug in their own `WalletInterface` implementations
/// - Custom `NetworkManager` for specialized network requirements
/// - Essential for a reusable library
///
/// ### 4. **Testing Without Mocks** 🧪
/// - Test implementations (`MockNetworkManager`) are
///   first-class types, not runtime injections
/// - No conditional compilation or feature flags needed for tests
/// - Type system ensures test and production code are compatible
///
/// ### 5. **No Binary Bloat** 📦
/// - Despite being generic, production binaries contain only ONE instantiation
/// - Test-only implementations are behind `#[cfg(test)]` and don't ship
/// - Same binary size as trait objects, but with zero runtime cost
///
/// ## Type Parameters
///
/// - `W: WalletInterface` - Handles UTXO tracking, address management, transaction processing
/// - `N: NetworkManager` - Manages peer connections, message routing, network protocol; by default
///   [`SpvRouter`](crate::network::SpvRouter)
/// - Event handlers are stored as `Vec<Arc<dyn EventHandler>>`
///
/// ## Common Configurations
///
/// While this struct is generic, most users will use standard configurations:
///
/// ```ignore
/// // Production configuration
/// type StandardSpvClient = DashSpvClient<WalletManager>;
///
/// // Test configuration
/// type TestSpvClient = DashSpvClient<WalletManager, MockNetworkManager>;
/// ```
///
/// ## Why Not Trait Objects?
///
/// Using `Arc<dyn WalletInterface>` instead of generics would:
/// - Add 5-10% runtime overhead from vtable dispatch
/// - Prevent compiler optimizations across trait boundaries
/// - Make the codebase less flexible for library users
/// - Not reduce binary size (production has one instantiation anyway)
///
/// The generic design is an intentional, beneficial architectural choice for a library.
pub struct DashSpvClient<W: WalletInterface, N: NetworkManager = crate::network::SpvRouter> {
    pub(super) config: Arc<RwLock<ClientConfig>>,
    pub(super) llmq_config: Arc<LlmqConfig>,
    pub(super) chain_setup: Arc<ChainSetup>,
    pub(super) fail_stop: Arc<SpvFailStop>,
    /// SPORK_19, one instance per client (PLAN-r1 §2.2.4).
    pub(super) sporks: Arc<dash_chain::StaticSporks>,
    pub(super) network: Arc<N>,
    pub(super) storage: Arc<Mutex<DiskStorageManager>>,
    /// External wallet implementation (required)
    pub(super) wallet: Arc<RwLock<W>>,
    /// With masternodes on: Platform's lookups and the owner's handle from the last link.
    pub(super) masternodes: Option<Arc<super::quorum_lookup::MnQueries>>,
    pub(super) sync_coordinator: Arc<Mutex<SyncCoordinator>>,
    /// The running sync loop, `None` while stopped. A loop whose `shutdown` is
    /// cancelled has failed and waits to be torn down. `run` and `stop` hold
    /// the lock throughout, so they never overlap.
    pub(super) sync_loop: Arc<Mutex<Option<SyncLoop>>>,
    /// Whether the sync loop is running, readable without locking `sync_loop`.
    /// Set once `run` started it, cleared as soon as it stops or fails.
    pub(super) running: Arc<AtomicBool>,
    /// Tasks the sync loop detached, each holding a client clone. `stop` waits for them.
    pub(super) detached_tasks: Arc<DetachedTasks>,
    /// A header task whose stop timed out: `clear_storage` and `try_stop` wait for it before they
    /// touch the store. It tripped the fail-stop, so no `run` follows.
    pub(super) late_header_task: Arc<super::chain_mode::LateHeaderTask>,
    /// The generations of every chain this client's runs open or replace.
    pub(super) chain_gens: super::chain::GenSource,
    pub(super) event_handlers: Arc<Vec<Arc<dyn super::EventHandler>>>,
    /// The wallets' open check, one for the client's life (DEC-2271).
    pub(super) open_check: Arc<WalletOpenCheck>,
    #[cfg(test)]
    pub(super) mn_probe: Arc<super::chain::MnProbe>,
    /// Each chain open's legacy and first-open events, for tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub(super) legacy_opens: Arc<parking_lot::Mutex<Vec<super::chain::LegacyOpen>>>,
    #[cfg(any(test, feature = "test-utils"))]
    pub(super) test_hooks: Arc<TestHooks>,
}

/// What the dashd suites set on a client and read back from it.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Default)]
pub(super) struct TestHooks {
    pub(super) mn_log: parking_lot::Mutex<super::chain::MnRequestLog>,
    pub(super) packs: parking_lot::Mutex<Option<Vec<dash_chain::AnchorPack>>>,
}

/// The background task of a running client.
pub(super) struct SyncLoop {
    /// Tells this loop apart from the ones `run` starts after it.
    pub(super) id: u64,
    pub(super) task: JoinHandle<()>,
    /// Stops the loop and the tasks that act on its events.
    pub(super) shutdown: CancellationToken,
    /// The tasks delivering events to the handlers. They outlive the loop, so the
    /// handlers also hear the peers the network drops while it stops.
    pub(super) monitors: Vec<JoinHandle<()>>,
    /// Stops `monitors`.
    pub(super) monitor_shutdown: CancellationToken,
    /// The run's header chain.
    pub(super) chain: ChainMode,
}

impl<W: WalletInterface, N: NetworkManager> Clone for DashSpvClient<W, N> {
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            llmq_config: Arc::clone(&self.llmq_config),
            chain_setup: Arc::clone(&self.chain_setup),
            fail_stop: Arc::clone(&self.fail_stop),
            sporks: Arc::clone(&self.sporks),
            network: Arc::clone(&self.network),
            storage: Arc::clone(&self.storage),
            wallet: Arc::clone(&self.wallet),
            masternodes: self.masternodes.clone(),
            sync_coordinator: Arc::clone(&self.sync_coordinator),
            sync_loop: Arc::clone(&self.sync_loop),
            running: Arc::clone(&self.running),
            detached_tasks: Arc::clone(&self.detached_tasks),
            late_header_task: Arc::clone(&self.late_header_task),
            chain_gens: self.chain_gens.clone(),
            event_handlers: Arc::clone(&self.event_handlers),
            open_check: Arc::clone(&self.open_check),
            #[cfg(test)]
            mn_probe: self.mn_probe.clone(),
            #[cfg(any(test, feature = "test-utils"))]
            legacy_opens: Arc::clone(&self.legacy_opens),
            #[cfg(any(test, feature = "test-utils"))]
            test_hooks: Arc::clone(&self.test_hooks),
        }
    }
}

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// The LLMQ parameters fixed when this client was constructed.
    pub fn llmq_config(&self) -> &Arc<LlmqConfig> {
        &self.llmq_config
    }

    /// The chain parameters fixed when this client was constructed.
    pub fn chain_setup(&self) -> &Arc<ChainSetup> {
        &self.chain_setup
    }

    /// The fail-stop latch shared with dash-chain for this client.
    pub fn fail_stop(&self) -> &Arc<SpvFailStop> {
        &self.fail_stop
    }

    // ============ Simple Getters ============

    /// Get a reference to the wallet.
    pub fn wallet(&self) -> &Arc<RwLock<W>> {
        &self.wallet
    }

    /// Get the network configuration.
    pub async fn network(&self) -> dashcore::Network {
        self.config.read().await.network
    }

    // ============ State Queries ============

    /// Check if the client is running. Does not wait for an ongoing `run` or `stop`.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub async fn tip_header(&self) -> Option<BlockHeaderTip> {
        self.storage.lock().await.get_tip().await
    }

    /// The height the stored header chain is anchored at, `None` before its first run. A run with
    /// a wallet born below it ends to lower the anchor.
    pub async fn anchor_height(&self) -> Option<u32> {
        let store = self.storage.lock().await.spv_store();
        store.view().meta.map(|meta| meta.anchor.1)
    }

    pub async fn header_at(&self, height: u32) -> StorageResult<Option<HashedBlockHeader>> {
        self.storage.lock().await.get_header(height).await
    }

    pub async fn header_height(&self, hash: &dashcore::BlockHash) -> StorageResult<Option<u32>> {
        self.storage.lock().await.get_header_height_by_hash(hash).await
    }

    /// Service flags advertised by the client's network in outbound `version` messages.
    pub fn local_services(&self) -> u64 {
        self.network.local_services()
    }

    /// Best ChainLock verified in the current run, if any.
    pub async fn best_verified_chainlock(
        &self,
    ) -> Option<dashcore::ephemerealdata::chain_lock::ChainLock> {
        let sync_loop = self.sync_loop.lock().await;
        sync_loop.as_ref()?.chain.best_verified_chainlock()
    }

    /// Processed tip and header tip read from one store snapshot. When `cap` is `Some`, the
    /// processed height is clamped to `[start_height, header_tip]`; when `None`, it is the header
    /// tip.
    pub async fn processed_tip(&self, cap: Option<u32>) -> StorageResult<Option<ProcessedTip>> {
        let store = self.storage.lock().await.spv_store();
        store.run(move |s| s.processed_tip_snapshot(cap)).await
    }

    /// Active block hash at `height` when within `[start_height, processed_tip]`.
    pub async fn active_hash_up_to(
        &self,
        height: u32,
        cap: Option<u32>,
    ) -> StorageResult<Option<dash_primitives::BlockHash>> {
        let store = self.storage.lock().await.spv_store();
        store.run(move |s| s.active_hash_up_to(height, cap)).await
    }

    /// Header entry for `hash` (active or off-chain) with confirmations counted against the
    /// processed tip, cumulative chain work, MTP and verified ChainLock status.
    pub async fn header_info(
        &self,
        hash: dash_primitives::BlockHash,
        cap: Option<u32>,
    ) -> StorageResult<Option<HeaderInfo>> {
        let best_cl = self.best_verified_chainlock().await.map(|cl| {
            (cl.block_height, dash_primitives::BlockHash::from(*cl.block_hash.as_byte_array()))
        });
        let store = self.storage.lock().await.spv_store();
        store.run(move |s| s.header_info(&hash, cap, best_cl)).await
    }

    /// The stored header chain for a caller that cannot wait on the client.
    pub async fn header_reader(&self) -> HeaderReader {
        HeaderReader::new(&self.storage.lock().await.spv_store())
    }

    /// Stored wallet-matched block at `height`, if present.
    pub async fn stored_block_at(&self, height: u32) -> StorageResult<Option<HashedBlock>> {
        let blocks = self.storage.lock().await.blocks();
        let block = blocks.read().await.load_block(height).await;
        block
    }

    // ============ Storage Operations ============

    /// Each chain open's legacy and first-open events so far (DEC-2241, Q-8).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn legacy_opens(&self) -> Vec<super::chain::LegacyOpen> {
        self.legacy_opens.lock().clone()
    }

    /// The masternode request log this client's later runs record into.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn mn_request_log(&self) -> super::chain::MnRequestLog {
        self.test_hooks.mn_log.lock().clone()
    }

    /// Has this client's later runs record into `log`, such as an earlier client's on the same
    /// storage.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_mn_request_log(&self, log: super::chain::MnRequestLog) {
        *self.test_hooks.mn_log.lock() = log;
    }

    /// Has this client's later runs select their anchor from `packs` in place of the network's
    /// embedded checkpoints.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_anchor_packs(&self, packs: Vec<dash_chain::AnchorPack>) {
        *self.test_hooks.packs.lock() = Some(packs);
    }

    /// Stop the client and clear all persisted storage (headers, filters, state, sync state)
    /// and the in-memory state derived from it. A failed stop fails it, with nothing cleared; so
    /// does a fail-stop that tripped during the stop, once: a second call clears.
    pub async fn clear_storage(&self) -> Result<()> {
        let mut sync_loop = self.sync_loop.lock().await;
        let mut cleared = self.stop_current(&mut sync_loop).await;
        if cleared.is_ok() {
            // A new run must not open the storage that is about to be cleared.
            cleared = self.wipe_locked().await;
        }
        drop(sync_loop);

        self.detached_tasks.wait().await;
        cleared
    }

    // ============ Configuration ============

    /// Update the client configuration.
    pub async fn update_config(&self, new_config: ClientConfig) -> Result<()> {
        // Validate new configuration
        new_config.validate().map_err(SpvError::Config)?;

        let mut config = self.config.write().await;

        // Ensure network hasn't changed
        if new_config.network != config.network {
            return Err(SpvError::Config("Cannot change network on running client".to_string()));
        }
        if new_config.chain_args != config.chain_args {
            return Err(SpvError::Config("Cannot change chain_args on running client".to_string()));
        }
        if new_config.devnet != config.devnet {
            return Err(SpvError::Config("Cannot change devnet on running client".to_string()));
        }
        if effective_chainlocks_enabled(&new_config) != effective_chainlocks_enabled(&config) {
            return Err(SpvError::Config(
                "Cannot change chainlocks_enabled on running client".to_string(),
            ));
        }
        if new_config.enable_masternodes != config.enable_masternodes {
            return Err(SpvError::Config(
                "Cannot change enable_masternodes on running client".to_string(),
            ));
        }

        // Update configuration
        *config = new_config;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::StorageError;
    use crate::test_utils::MockNetworkManager;
    use dashcore::{Address, Block, Network, Transaction};
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use tempfile::TempDir;

    async fn test_client(
        dir: &TempDir,
    ) -> DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager> {
        let config = ClientConfig::regtest()
            .without_filters()
            .without_masternodes()
            .with_storage_path(dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![]).await.unwrap()
    }

    #[tokio::test]
    async fn read_only_accessors_report_headers_blocks_chainlock_and_services() {
        let dir = TempDir::new().unwrap();
        let client = test_client(&dir).await;

        assert_eq!(client.local_services(), 0);
        assert!(client.best_verified_chainlock().await.is_none());
        assert!(client.processed_tip(None).await.unwrap().is_none());
        assert!(client.active_hash_up_to(0, None).await.unwrap().is_none());
        assert!(client.stored_block_at(1).await.unwrap().is_none());

        let mut headers = Vec::new();
        let mut prev = dashcore::BlockHash::all_zeros();
        for h in 0..5u32 {
            let mut hdr = dashcore::block::Header::dummy(h);
            hdr.prev_blockhash = prev;
            hdr.time = 1_700_000_000 + h * 60;
            hdr.bits = dashcore::CompactTarget::from_consensus(0x207f_ffff);
            let hashed = HashedBlockHeader::from(hdr);
            prev = *hashed.hash();
            headers.push(hashed);
        }
        client.storage.lock().await.store_headers(&headers).await.unwrap();

        let full_tip = client.processed_tip(None).await.unwrap().unwrap();
        assert_eq!(full_tip.height, 4);
        assert_eq!(full_tip.header_tip, 4);
        assert_eq!(full_tip.hash.as_bytes(), headers[4].hash().as_byte_array());
        assert_eq!(full_tip.median_time_past, 1_700_000_000 + 2 * 60);
        assert_eq!(full_tip.chain_work.len(), 64);

        let capped = client.processed_tip(Some(2)).await.unwrap().unwrap();
        assert_eq!(capped.height, 2);
        assert_eq!(capped.header_tip, 4);
        assert_eq!(capped.hash.as_bytes(), headers[2].hash().as_byte_array());

        let h2 = client.active_hash_up_to(2, Some(2)).await.unwrap().unwrap();
        assert_eq!(h2.as_bytes(), headers[2].hash().as_byte_array());
        assert!(client.active_hash_up_to(3, Some(2)).await.unwrap().is_none());

        let info2 = client.header_info(h2, Some(2)).await.unwrap().unwrap();
        assert_eq!(info2.height, 2);
        assert_eq!(info2.confirmations, 1);
        assert!(info2.next.is_none());
        assert!(info2.is_active);
        assert!(!info2.chainlock);

        let h3 = dash_primitives::BlockHash::from(*headers[3].hash().as_byte_array());
        let info3 = client.header_info(h3, Some(2)).await.unwrap().unwrap();
        assert_eq!(info3.height, 3);
        assert_eq!(info3.confirmations, -1);
        assert!(info3.next.is_none());

        let reader = client.header_reader().await;
        assert_eq!(reader.start().unwrap(), Some(0));
        assert_eq!(reader.tip().unwrap(), Some((4, full_tip.hash)));
        assert_eq!((reader.hash_at(2).unwrap(), reader.hash_at(5).unwrap()), (Some(h2), None));
        let found = reader.find(&h3).unwrap().unwrap();
        assert_eq!((found.height, found.confirmations, found.is_active), (3, 2, true));
        assert!(reader.find(&dash_primitives::BlockHash::default()).unwrap().is_none());

        let address = Address::dummy(Network::Regtest, 0);
        let cb = Transaction::dummy_coinbase(&address, 50);
        let mut block = Block::dummy(2, vec![cb]);
        block.header = *headers[2].header();
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        let stored = HashedBlock::from(block);
        client.storage.lock().await.store_block(2, stored.clone()).await.unwrap();
        assert_eq!(client.stored_block_at(2).await.unwrap(), Some(stored));
        assert!(client.stored_block_at(3).await.unwrap().is_none());

        // The reader does not keep the store open.
        client.shutdown().await.unwrap();
        assert!(matches!(reader.tip(), Err(StorageError::ShuttingDown)));
        test_client(&dir).await;
    }
}
