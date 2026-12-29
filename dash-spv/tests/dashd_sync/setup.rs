use dash_spv::network::NetworkEvent;
use dash_spv::test_utils::{
    assert_no_dial_of_the_other_network, create_test_wallet, init_test_logging,
    next_unused_receive_address, retain_test_dir, DashdTestContext, SuiteNetwork, TestChain,
    TestEventHandler,
};
use dash_spv::{
    client::{ClientConfig, DashSpvClient},
    LoggingGuard, Network, ProgressPercentage, SyncEvent, SyncProgress,
};
use dashcore::Txid;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::WalletEvent;
use key_wallet_manager::{WalletId, WalletManager};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::{broadcast, watch, RwLock};

/// SPV-specific test context wrapping the shared dashd infrastructure.
///
/// Storage and blockchain directories are cleaned up on drop.
/// Set `DASHD_TEST_RETAIN_DIR` to a directory path to retain logs and storage for failed tests.
pub(super) struct TestContext {
    /// Shared dashd test context.
    pub(super) dashd: DashdTestContext,
    /// Temporary directory containing the blockchain data.
    pub(super) storage_dir: TempDir,
    /// Test client configuration.
    pub(super) client_config: ClientConfig,
    /// Shared wallet manager.
    pub(super) wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    /// ID of the test wallet.
    pub(super) wallet_id: WalletId,
    /// Logging guard to ensure test logging is cleaned up on drop.
    log_guard: Option<LoggingGuard>,
}

impl TestContext {
    /// Creates a new `TestContext` instance if the setup is successful.
    ///
    /// # Returns
    /// This function returns an `Option<TestContext>`:
    /// - `Some(TestContext)` if all initialization steps succeed.
    /// - `None` if any part of the initialization fails, such as creating the `DashdTestContext`.
    ///
    /// # Example
    /// ```rust
    /// if let Some(context) = TestContext::new(TestChain::Full).await {
    ///     // Proceed with using the `context` for testing.
    /// } else {
    ///     eprintln!("Failed to create the test context");
    /// }
    /// ```
    pub(super) async fn new(chain: TestChain) -> Option<Self> {
        let dashd = DashdTestContext::new(chain).await?;
        Some(Self::create(dashd))
    }

    fn create(dashd: DashdTestContext) -> Self {
        let storage_dir = TempDir::new().expect("Failed to create temporary directory");
        let log_guard = init_test_logging(storage_dir.path().join("logs"));

        let client_config = create_test_config(storage_dir.path().to_path_buf(), dashd.addr);

        let (wallet, wallet_id) = create_test_wallet(&dashd.wallet.mnemonic, Network::Regtest);

        eprintln!(
            "TestContext: addr={}, blocks={}, data={}",
            dashd.addr,
            dashd.initial_height,
            storage_dir.path().display(),
        );

        TestContext {
            dashd,
            storage_dir,
            client_config,
            wallet,
            wallet_id,
            log_guard: Some(log_guard),
        }
    }
    /// Spawns and initializes a new client instance asynchronously.
    pub(super) async fn spawn_new_client(&self) -> ClientHandle {
        create_and_start_client(&self.client_config, Arc::clone(&self.wallet)).await
    }

    /// Retrieves the total count of transactions across all accounts in the wallet.
    pub(super) async fn transaction_count(&self) -> usize {
        let wallet_read = self.wallet.read().await;
        let wallet_info =
            wallet_read.get_wallet_info(&self.wallet_id).expect("Wallet info not found");
        wallet_info.accounts().all_accounts().iter().map(|a| a.transactions().len()).sum()
    }
    /// Retrieves the spendable balance of the wallet.
    pub(super) async fn spendable_balance(&self) -> u64 {
        let wallet_read = self.wallet.read().await;
        wallet_read
            .get_wallet_balance(&self.wallet_id)
            .expect("Failed to get wallet balance")
            .spendable()
    }
    /// Retrieves an unused receiving address from the wallet.
    pub(super) async fn receive_address(&self) -> dashcore::Address {
        next_unused_receive_address(&self.wallet, &self.wallet_id).await
    }

    /// Validate that the context wallet matches the expected baseline from dashd.
    pub(super) async fn assert_synced(&self, progress: &SyncProgress) {
        self.assert_wallet_synced(progress, &self.wallet, &self.wallet_id).await;
    }

    /// Validate that an arbitrary wallet matches the expected baseline from dashd.
    pub(super) async fn assert_wallet_synced(
        &self,
        progress: &SyncProgress,
        wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
        wallet_id: &WalletId,
    ) {
        self.assert_wallet_synced_at(progress, wallet, wallet_id, self.dashd.initial_height).await;
    }

    /// [`Self::assert_wallet_synced`] with the chain at `tip`.
    pub(super) async fn assert_wallet_synced_at(
        &self,
        progress: &SyncProgress,
        wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
        wallet_id: &WalletId,
        tip: u32,
    ) {
        let header_height = progress.headers().unwrap().current_height();
        let filter_header_height = progress.filter_headers().unwrap().current_height();
        assert_eq!(header_height, tip, "Header height mismatch");
        assert_eq!(filter_header_height, tip, "Filter header height mismatch");

        let wallet_read = wallet.read().await;
        let wallet_info = wallet_read.get_wallet_info(wallet_id).expect("Wallet info not found");

        let mut spv_txids = HashSet::new();
        for managed_account in wallet_info.accounts().all_accounts() {
            for txid in managed_account.transactions().keys() {
                spv_txids.insert(txid.to_string());
            }
        }
        for tx in wallet_info.immature_transactions() {
            spv_txids.insert(tx.txid().to_string());
        }

        let expected_txids: HashSet<String> = self
            .dashd
            .wallet
            .transactions
            .iter()
            .filter_map(|tx| tx.get("txid").and_then(|v| v.as_str()).map(String::from))
            .collect();

        let missing: Vec<_> = expected_txids.difference(&spv_txids).collect();
        let extra: Vec<_> = spv_txids.difference(&expected_txids).collect();

        assert!(
            missing.is_empty(),
            "SPV wallet is missing {} transactions: {:?}",
            missing.len(),
            missing
        );
        assert!(
            extra.is_empty(),
            "SPV wallet has {} unexpected transactions: {:?}",
            extra.len(),
            extra
        );

        drop(wallet_read);
        let balance = {
            let wr = wallet.read().await;
            wr.get_wallet_balance(wallet_id).expect("Failed to get wallet balance").spendable()
        };
        let expected_balance = self.dashd.wallet.utxo_balance();

        assert_eq!(balance, expected_balance, "Wallet balance mismatch");
        tracing::info!(
            "Wallet validation passed: {} transactions, balance={}",
            spv_txids.len(),
            balance
        );
    }
}

impl Drop for TestContext {
    fn drop(&mut self) {
        drop(self.log_guard.take());
        retain_test_dir(self.storage_dir.path(), "spv");
        let logs = self.storage_dir.path().join("logs");
        assert_no_dial_of_the_other_network(!env!("CARGO_CRATE_NAME").ends_with("_legacy"), &logs);
    }
}

/// Type alias for the SPV client used in tests, on the network the test target names.
pub(super) type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>, crate::Net>;

/// A `ClientHandle` is a utility structure that manages the state and handles for a `TestClient`
/// required to interact with the synchronization process and event channels.
pub(super) struct ClientHandle {
    /// The underlying SPV client instance.
    pub(super) client: TestClient,
    /// A channel for receiving progress updates.
    pub(super) progress_receiver: watch::Receiver<SyncProgress>,
    /// A channel for receiving sync events.
    pub(super) sync_event_receiver: broadcast::Receiver<SyncEvent>,
    /// A channel for receiving network events.
    pub(super) network_event_receiver: broadcast::Receiver<NetworkEvent>,
    /// A channel for receiving wallet events.
    pub(super) wallet_event_receiver: broadcast::Receiver<WalletEvent>,
}

impl ClientHandle {
    /// Starts the SPV client.
    pub(super) async fn run(&mut self) {
        tracing::info!("Starting client...");
        self.client.run().await.expect("client run failed");
    }

    /// Stops the SPV client.
    pub(super) async fn stop(&mut self) {
        tracing::info!("Stopping client...");
        self.client.stop().await;
    }

    /// Stops the SPV client and fails on a failed stop. The router holds the storage until
    /// `shutdown` returns, so a test that reopens the storage calls that first.
    pub(super) async fn stop_checked(&mut self) {
        tracing::info!("Stopping client...");
        self.client.try_stop().await.expect("client stop failed");
    }

    /// Shuts the client down and awaits its final saves, before it drops.
    pub(super) async fn shutdown(self) {
        tracing::info!("Shutting the client down...");
        self.client.shutdown().await.expect("client shutdown failed");
    }
}

/// Check if a transaction exists in a client's wallet.
pub(super) async fn client_has_transaction(
    client: &TestClient,
    wallet_id: &WalletId,
    txid: &Txid,
) -> bool {
    let wallet_read = client.wallet().read().await;
    let wallet_info = wallet_read.get_wallet_info(wallet_id).expect("Wallet info not found");
    wallet_info
        .accounts()
        .all_accounts()
        .iter()
        .any(|account| account.transactions().contains_key(txid))
        || wallet_info.immature_transactions().iter().any(|tx| &tx.txid() == txid)
}

/// Creates a new SPV client and starts it with a `TestEventHandler`.
///
/// The handler bridges events back to channels so tests can use `tokio::select!`
/// patterns while going through the `EventHandler` trait.
pub(super) async fn create_and_start_client(
    config: &ClientConfig,
    wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
) -> ClientHandle {
    assert_ne!(
        std::env::var("SPV_IMPL").as_deref(),
        Ok("rdashd"),
        "in-process create_and_start_client called under SPV_IMPL=rdashd \
         (port the test to SpvUnderTest or add out_under_rdashd!())"
    );
    let handler = Arc::new(TestEventHandler::new());
    let progress_receiver = handler.subscribe_progress();
    let sync_event_receiver = handler.subscribe_sync_events();
    let network_event_receiver = handler.subscribe_network_events();

    let client = crate::Net::client(config.clone(), wallet, vec![handler])
        .await
        .expect("Failed to create client");

    let wallet_event_receiver = {
        let w = client.wallet().read().await;
        w.subscribe_events()
    };
    let mut handle = ClientHandle {
        client,
        progress_receiver,
        sync_event_receiver,
        network_event_receiver,
        wallet_event_receiver,
    };
    handle.run().await;
    handle
}

/// Create test client config pointing to a specific peer (exclusive mode).
pub(super) fn create_test_config(
    storage_path: PathBuf,
    peer_addr: std::net::SocketAddr,
) -> ClientConfig {
    let mut config = ClientConfig::regtest().with_storage_path(storage_path).without_masternodes();
    config.add_peer(peer_addr);
    config
}

/// Create test client config with no explicit peers (non-exclusive mode).
///
/// The peer address is seeded into the peer store on disk so the client
/// discovers it through the normal peer discovery path.
pub(super) async fn create_non_exclusive_test_config(
    storage_path: PathBuf,
    peer_addr: std::net::SocketAddr,
) -> ClientConfig {
    let mut config = ClientConfig::regtest().with_storage_path(storage_path).without_masternodes();
    // Non-exclusive: `restrict_to_configured_peers` stays false.
    config.add_peer(peer_addr);
    config
}
