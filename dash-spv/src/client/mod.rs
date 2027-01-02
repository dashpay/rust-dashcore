//! High-level client API for the Dash SPV client.
//!
//! Provides `DashSpvClient`, the main entry point for SPV operations including
//! sync orchestration, mempool tracking, peer/masternode queries, and transaction
//! broadcasting.
//!
//! ## Module Structure
//!
//! - `config.rs` - Client configuration
//! - `core.rs` - Core `DashSpvClient` struct definition and simple accessors
//! - `lifecycle.rs` - Client lifecycle (new, stop)
//! - `events.rs` - Event emission and progress tracking receivers
//! - `queries.rs` - Peer, masternode, and balance queries
//! - `transactions.rs` - Transaction operations (e.g., broadcast)
//! - `sync_coordinator.rs` - Sync orchestration and network monitoring

pub mod config;
pub mod devnet;
pub mod event_handler;

mod core;
mod events;
mod lifecycle;
mod queries;
mod sync_coordinator;
mod transactions;

// Re-export public types from extracted modules
pub use config::ClientConfig;
pub use devnet::DevnetConfig;
pub use event_handler::EventHandler;

// Re-export the main client struct
pub use core::DashSpvClient;

#[cfg(test)]
mod config_test;

#[cfg(test)]
mod tests {
    use super::{ClientConfig, DashSpvClient, EventHandler};
    use crate::client::config::MempoolStrategy;
    use crate::error::MasternodeListNotCurrentError::{Disabled, NotRunning, Syncing};
    use crate::storage::{FilterStorage, StorageManager};
    use crate::test_utils::MockNetworkManager;
    use crate::Network;
    use futures::poll;
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use std::pin::pin;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
    use tokio::sync::{Mutex, RwLock};
    use tokio::time::timeout;
    use tokio::{select, task};

    type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager>;

    async fn offline_client(config: ClientConfig) -> TestClient {
        offline_client_with_handler(config, Arc::new(())).await
    }

    async fn offline_client_with_handler(
        config: ClientConfig,
        handler: Arc<dyn EventHandler>,
    ) -> TestClient {
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![handler])
            .await
            .expect("client construction must succeed")
    }

    /// Pauses a failed sync loop before it detaches the task that stops it.
    struct PauseFailedLoops {
        failed: UnboundedSender<()>,
        released: Mutex<Receiver<()>>,
    }

    impl EventHandler for PauseFailedLoops {
        fn on_error(&self, _error: &str) {
            self.failed.send(()).unwrap();
            let released = self.released.try_lock().unwrap();
            let _ = task::block_in_place(|| released.recv_timeout(Duration::from_secs(60)));
        }
    }

    /// A client whose failed sync loops are paused. The receiver tells of each one, and a message
    /// to the sender releases it. Needs a multi-threaded runtime.
    async fn client_with_paused_loops(
        config: ClientConfig,
    ) -> (TestClient, UnboundedReceiver<()>, Sender<()>) {
        let (failed_tx, failed_rx) = unbounded_channel();
        let (release, released) = channel();
        let handler = PauseFailedLoops {
            failed: failed_tx,
            released: Mutex::new(released),
        };
        (offline_client_with_handler(config, Arc::new(handler)).await, failed_rx, release)
    }

    async fn fail_loop(client: &TestClient, failed: &mut UnboundedReceiver<()>) {
        client.network.close_network_events().await;
        timeout(Duration::from_secs(30), failed.recv()).await.expect("the loop must fail").unwrap();
    }

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// Construct a mainnet client with the given wallet birth height and optional
    /// explicit `start_from_height`, then return the height and hash its chain is
    /// anchored at.
    async fn anchored_tip(
        birth_height: u32,
        start_from_height: Option<u32>,
    ) -> (u32, Option<dashcore::BlockHash>) {
        let mut wallet_manager = WalletManager::<ManagedWalletInfo>::new(Network::Mainnet);
        wallet_manager
            .create_wallet_from_mnemonic(
                TEST_MNEMONIC,
                birth_height,
                WalletAccountCreationOptions::Default,
            )
            .expect("wallet creation must succeed");
        let wallet = Arc::new(RwLock::new(wallet_manager));

        let temp_dir = TempDir::new().unwrap();
        let mut config = ClientConfig::mainnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        config.start_from_height = start_from_height;

        let client =
            DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
                .await
                .expect("client construction must succeed");
        let tip = client.tip_header().await.unwrap();
        (tip.as_ref().map_or(0, |tip| tip.height()), tip.map(|tip| *tip.hash()))
    }

    #[tokio::test]
    async fn birth_height_anchors_chain_to_nearest_checkpoint() {
        // A wallet birth height below mainnet's HD/BIP39 activation floor is clamped up to
        // the floor, which anchors at the nearest checkpoint at or before it: the 200_000
        // checkpoint. The stored tip carries the trusted checkpoint hash (what the next
        // header's `prev_blockhash` is validated against), not a hash recomputed from a header.
        // 120_000 is below mainnet's HD/BIP39 sync floor, so it is clamped up.
        let (height, hash) = anchored_tip(120_000, None).await;
        assert_eq!(height, 200_000);
        let expected: dashcore::BlockHash =
            "000000000004d0615ff622ec78457ca211dc63fc9c62cca9d9d9af7206be721b".parse().unwrap();
        assert_eq!(hash, Some(expected));

        // Birth height 0 no longer drags mainnet sync to genesis; it floors at HD activation.
        assert_eq!(anchored_tip(0, None).await.0, 200_000);

        // A birth height above the floor is unaffected and anchors at the nearest
        // checkpoint at or below it.
        assert_eq!(anchored_tip(560_000, None).await.0, 550_000);

        // Explicit `start_from_height` wins over the wallet birth height and is honored
        // even below the floor.
        assert_eq!(anchored_tip(120_000, Some(60_000)).await.0, 50_000);
    }

    /// `stop` waits for the task a failed loop detached, so nothing uses the storage once it
    /// returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_waits_for_the_stop_of_a_failed_loop() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let (client, mut failed, release) = client_with_paused_loops(config).await;
        client.run().await.expect("client must start");
        fail_loop(&client, &mut failed).await;

        let mut stop = pin!(client.stop());
        assert!(poll!(&mut stop).is_pending(), "the failed loop has not ended");
        release.send(()).unwrap();
        timeout(Duration::from_secs(30), stop).await.expect("the stop must end");
        assert_eq!(Arc::strong_count(&client.storage), 1);
    }

    /// While a stop waits for the task that stops a failed loop, a second loop that fails can still
    /// end. Otherwise a stop of that second loop, which has `sync_loop` locked, would never return,
    /// and the task of the first loop would never get that lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_stops_and_two_failed_loops_do_not_wait_for_each_other() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let (client, mut failed, release) = client_with_paused_loops(config).await;
        client.run().await.unwrap();
        fail_loop(&client, &mut failed).await;

        // They get the lock in this order, and the task of the first loop after them.
        let mut first = pin!(client.stop());
        let mut run = pin!(client.run());
        let mut second = pin!(client.stop());
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut run).is_pending());
        assert!(poll!(&mut second).is_pending());
        release.send(()).unwrap();
        timeout(Duration::from_secs(30), async {
            select! {
                _ = &mut first => panic!("the first stop must wait for the task of its loop"),
                result = &mut run => result.unwrap(),
            }
        })
        .await
        .expect("the run must start");

        // The second stop is next, but takes the loop only when it is polled again.
        fail_loop(&client, &mut failed).await;
        assert!(poll!(&mut first).is_pending(), "the task of the first loop has no lock yet");
        release.send(()).unwrap();
        timeout(Duration::from_secs(30), second).await.expect("the second stop must end");
        timeout(Duration::from_secs(30), first).await.expect("the first stop must end");
        assert_eq!(Arc::strong_count(&client.storage), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_during_a_clear_starts_on_the_wiped_storage() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().without_filters().with_storage_path(temp_dir.path());
        let (client, mut failed, release) = client_with_paused_loops(config).await;
        client.run().await.unwrap();
        fail_loop(&client, &mut failed).await;

        timeout(Duration::from_secs(30), async {
            // The clear waits for the task of the failed loop, which gets the lock after the run.
            let mut clear = pin!(client.clear_storage());
            let mut run = pin!(client.run());
            assert!(poll!(&mut clear).is_pending());
            assert!(poll!(&mut run).is_pending());
            release.send(()).unwrap();
            select! {
                _ = &mut clear => panic!("the clear must wait for the task of the failed loop"),
                result = &mut run => result.unwrap(),
            }
            clear.await.unwrap();
        })
        .await
        .expect("neither the clear nor the run may hang");

        assert!(client.is_running());
        assert!(
            client.tip_header().await.unwrap().is_some(),
            "the running client has its anchor stored"
        );
        assert!(client.progress().await.masternodes().is_ok());
        client.stop().await;
    }

    #[tokio::test]
    async fn stored_filters_start_height_is_the_lowest_stored_filter() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().with_storage_path(temp_dir.path());
        let client = offline_client(config.clone()).await;
        assert_eq!(client.stored_filters_start_height().await, None);

        {
            let mut storage = client.storage.lock().await;
            for height in 5_000..5_003 {
                storage.store_filter(height, &[1, 2, 3]).await.unwrap();
            }
            // Saves the filters, as stopping a running client does.
            storage.stop().await;
        }
        assert_eq!(client.stored_filters_start_height().await, Some(5_000));

        drop(client);
        let reopened = offline_client(config).await;
        assert_eq!(reopened.stored_filters_start_height().await, Some(5_000));

        reopened.clear_storage().await.unwrap();
        assert_eq!(reopened.stored_filters_start_height().await, None);
    }

    #[tokio::test]
    async fn client_exposes_shared_wallet_manager() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::mainnet()
            .without_filters()
            .without_masternodes()
            .with_mempool_tracking(MempoolStrategy::FetchAll)
            .with_storage_path(temp_dir.path());

        let network_manager = MockNetworkManager::new();
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));

        let client = DashSpvClient::new(config, network_manager, wallet, vec![Arc::new(())])
            .await
            .expect("client construction must succeed");

        // Verify the wallet is accessible
        let wallet_ref = client.wallet();
        let _wallet_guard = wallet_ref.read().await;
    }

    #[tokio::test]
    async fn no_masternode_list_is_current_without_a_running_synced_client() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().without_filters();
        let on = config.clone().with_storage_path(temp_dir.path().join("on"));
        let off = config.with_storage_path(temp_dir.path().join("off")).without_masternodes();

        let client = offline_client(on.clone()).await;
        assert_eq!(client.check_masternode_list().await, Err(NotRunning));
        client.run().await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Syncing));
        assert_eq!(client.current_masternode_list().await, Err(Syncing));
        client.update_config(on.without_masternodes()).await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Syncing));
        client.stop().await;
        assert_eq!(client.check_masternode_list().await, Err(NotRunning));
        client.run().await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Disabled));
        client.stop().await;

        let client = offline_client(off.clone()).await;
        assert_eq!(client.check_masternode_list().await, Err(Disabled));
        let mut on_later = off;
        on_later.enable_masternodes = true;
        client.update_config(on_later).await.unwrap();
        client.run().await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Disabled));
        assert_eq!(client.current_masternode_list().await, Err(Disabled));
        client.stop().await;
    }
}
