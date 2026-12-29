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

pub mod anchor;
pub mod chain;
mod chain_mode;
pub mod config;
pub mod devnet;
pub mod event_handler;
pub mod mn_status;

mod core;
mod events;
mod fail_stop;
mod lifecycle;
mod llmq;
mod queries;
pub mod quorum_lookup;
#[cfg(test)]
mod rig_owner;
mod sync_coordinator;
mod transactions;

#[cfg(test)]
pub(crate) use lifecycle::chain_sporks;

/// [`chain_sporks`] for `config`, on its network's chain setup.
#[cfg(test)]
pub(crate) fn config_sporks(config: &ClientConfig) -> std::sync::Arc<dash_chain::StaticSporks> {
    chain_sporks(config, llmq::llmq_config(config).expect("the network's LLMQ config").params())
}
pub(crate) use lifecycle::effective_chainlocks_enabled;
pub(crate) use llmq::chain_setup;

// Re-export public types from extracted modules
pub use config::{default_chainlocks_enabled, ClientConfig};
pub use devnet::DevnetConfig;
pub use event_handler::{EventBus, EventHandler, LagSnapshot, PeersSnapshot};
pub use fail_stop::{FailStopCause, FailStopSource, SpvFailStop};
pub use lifecycle::{NetworkFactory, Prebuilt};

// Re-export the main client struct
pub use core::DashSpvClient;

#[cfg(test)]
mod config_test;

#[cfg(test)]
mod tests {
    use super::{ClientConfig, DashSpvClient};
    use crate::client::config::MempoolStrategy;
    use crate::error::MasternodeListNotCurrentError::{Disabled, NotRunning, Syncing};
    use crate::error::NetworkResult;
    use crate::network::{
        MessageType, Misbehaviour, NetworkEvent, NetworkManager, PeerRef, RequestId, SubCap,
        Subscription,
    };
    use crate::test_utils::MockNetworkManager;
    use crate::Network;
    use dash_chain::FailStop;
    use dashcore::network::message::NetworkMessage;
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::sync::broadcast;
    use tokio::sync::RwLock;
    use tokio::task;
    use tokio::time::{sleep, timeout};

    type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>, MockNetworkManager>;

    async fn offline_client(config: ClientConfig) -> TestClient {
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
            .await
            .expect("client construction must succeed")
    }

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// Construct a mainnet client with the given wallet birth height and optional
    /// explicit `start_from_height`, run it once, then return the height and hash its chain's
    /// first open anchored at.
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
        assert!(client.tip_header().await.is_none(), "construction writes no header");
        client.run().await.expect("the first run opens the chain");
        let tip = client.tip_header().await;
        client.stop().await;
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

    /// The mock network, counting its stops.
    #[derive(Default)]
    struct Stops(MockNetworkManager, AtomicU32);

    #[async_trait::async_trait]
    impl NetworkManager for Stops {
        async fn start(&self) {
            self.0.start().await
        }
        async fn stop(&self) {
            self.1.fetch_add(1, Ordering::Relaxed);
            self.0.stop().await
        }
        fn enqueue(&self, msg: NetworkMessage) -> bool {
            self.0.enqueue(msg)
        }
        async fn send_to(&self, peer: &PeerRef, msg: NetworkMessage) -> bool {
            self.0.send_to(peer, msg).await
        }
        fn connection_open(&self, peer: &PeerRef) -> bool {
            self.0.connection_open(peer)
        }
        async fn broadcast(&self, msg: NetworkMessage) -> NetworkResult<()> {
            self.0.broadcast(msg).await
        }
        fn dispatch_local(&self, msg: NetworkMessage) -> bool {
            self.0.dispatch_local(msg)
        }
        async fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
            NetworkManager::subscribe(&self.0, kinds, cap).await
        }
        fn request_answered(&self, id: RequestId) {
            self.0.request_answered(id)
        }
        fn cancel(&self, id: RequestId) {
            self.0.cancel(id)
        }
        fn events(&self) -> broadcast::Receiver<NetworkEvent> {
            self.0.events()
        }
        fn tip(&self) -> u32 {
            self.0.tip()
        }
        async fn connected_count(&self) -> u32 {
            self.0.connected_count().await
        }
        fn disconnects(&self) -> u64 {
            self.0.disconnects()
        }
        async fn connected_peers(&self) -> Vec<SocketAddr> {
            self.0.connected_peers().await
        }
        async fn connected_peer_refs(&self) -> Vec<PeerRef> {
            self.0.connected_peer_refs().await
        }
        fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
            self.0.misbehaving(peer, why)
        }
    }

    /// `shutdown` of a client on a network with no final saves, as the legacy one, stops that
    /// network: once for a client that never ran, and once more after the client's own stop.
    #[tokio::test]
    async fn shutdown_of_a_legacy_client_stops_its_network() {
        for ran in [false, true] {
            let temp_dir = TempDir::new().unwrap();
            let config = ClientConfig::testnet()
                .without_filters()
                .without_masternodes()
                .with_storage_path(temp_dir.path());
            let wallet =
                Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
            let client = DashSpvClient::new(config, Stops::default(), wallet, vec![Arc::new(())])
                .await
                .expect("client construction must succeed");
            if ran {
                client.run().await.expect("client must start");
            }
            let network = client.network.clone();
            timeout(Duration::from_secs(30), client.shutdown()).await.unwrap().unwrap();
            assert_eq!(network.1.load(Ordering::Relaxed), 1 + u32::from(ran), "ran: {ran}");
            assert_eq!(Arc::strong_count(&network), 1, "ran: {ran}");
        }
    }

    /// A failed sync loop is stopped by a task of its own, and `stop` waits for
    /// it, so it no longer holds the storage once `stop` returns.
    #[tokio::test]
    async fn stop_waits_for_the_stop_of_a_failed_loop() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client =
            DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
                .await
                .expect("client construction must succeed");

        client.run().await.expect("client must start");
        client.network.close_network_events().await;

        timeout(Duration::from_secs(5), async {
            while client.is_running() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the loop must fail");

        // The loop's own task can be done by now, so a slow one joins it.
        let slow = client.clone();
        client.detached_tasks.spawn(async move {
            sleep(Duration::from_millis(500)).await;
            drop(slow);
        });
        client.stop().await;
        assert_eq!(Arc::strong_count(&client.storage), 1);
    }

    /// BL-911: a blocking store job a task left running when it was aborted, as the sync
    /// coordinator's shutdown aborts its managers, ends before `stop` returns, and its write is
    /// kept.
    #[tokio::test]
    async fn stop_waits_for_a_store_job_an_aborted_task_left_running() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(
            config.clone(),
            MockNetworkManager::new(),
            wallet,
            vec![Arc::new(())],
        )
        .await
        .expect("client construction must succeed");
        client.run().await.expect("client must start");

        let store = client.storage.lock().await.store().clone();
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let job = tokio::spawn(async move {
            store
                .run(move |s| {
                    let _ = started.send(());
                    let _ = held.recv();
                    s.put_metadata("bl911", b"written")
                })
                .await
        });
        running.await.unwrap();
        job.abort();

        {
            let stop = client.try_stop();
            tokio::pin!(stop);
            assert!(
                timeout(Duration::from_secs(2), &mut stop).await.is_err(),
                "stop returned while a store job was still running"
            );
            release.send(()).unwrap();
            stop.await.unwrap();
        }
        drop(client);

        let reopened = crate::storage::DiskStorageManager::new(&config).await.unwrap();
        let stored = reopened.store().run(|s| s.metadata("bl911")).await.unwrap();
        assert_eq!(stored, Some(b"written".to_vec()));
    }

    #[tokio::test]
    async fn a_run_during_a_clear_starts_on_the_wiped_storage() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().without_filters().with_storage_path(temp_dir.path());
        let client = offline_client(config).await;
        client.run().await.unwrap();

        timeout(Duration::from_secs(30), async {
            // `clear_storage` cannot return while this task runs, so the run below overlaps it.
            let (release, released) = tokio::sync::oneshot::channel::<()>();
            client.detached_tasks.spawn(async move { drop(released.await) });
            let clearing = client.clone();
            let clearing = tokio::spawn(async move { clearing.clear_storage().await });
            while client.is_running() {
                assert!(!clearing.is_finished(), "the clear must stop the client");
                task::yield_now().await;
            }
            client.run().await.unwrap();
            assert!(!clearing.is_finished());
            release.send(()).unwrap();
            clearing.await.unwrap().unwrap();
        })
        .await
        .expect("neither the clear nor the run may hang");

        assert!(client.is_running());
        assert!(client.tip_header().await.is_some(), "the running client has its anchor stored");
        assert!(client.progress().await.masternodes().is_ok());
        client.stop().await;
    }

    #[tokio::test]
    async fn no_masternode_list_is_current_without_a_running_synced_client() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().without_filters();
        let on = config.clone().with_storage_path(temp_dir.path().join("on"));
        let off = config.with_storage_path(temp_dir.path().join("off")).without_masternodes();

        let client = offline_client(on).await;
        assert_eq!(client.check_masternode_list().await, Err(NotRunning));
        assert_eq!(client.current_masternode_list().await, Err(NotRunning));
        client.run().await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Syncing));
        assert_eq!(client.current_masternode_list().await, Err(Syncing));
        client.stop().await;
        assert_eq!(client.check_masternode_list().await, Err(NotRunning));

        let client = offline_client(off).await;
        assert_eq!(client.check_masternode_list().await, Err(Disabled));
        client.run().await.unwrap();
        assert_eq!(client.check_masternode_list().await, Err(Disabled));
        assert_eq!(client.current_masternode_list().await, Err(Disabled));
        client.stop().await;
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
    async fn each_client_has_its_own_shared_fail_stop_latch() {
        let make_client = |path: &std::path::Path| {
            let path = path.to_path_buf();
            async move {
                let config = ClientConfig::mainnet()
                    .without_filters()
                    .without_masternodes()
                    .with_storage_path(path);
                let wallet =
                    Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
                DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
                    .await
                    .expect("client construction must succeed")
            }
        };

        let first_dir = TempDir::new().unwrap();
        let second_dir = TempDir::new().unwrap();
        let first = make_client(first_dir.path()).await;
        let second = make_client(second_dir.path()).await;
        assert!(!Arc::ptr_eq(first.fail_stop(), second.fail_stop()));
        assert!(!first.fail_stop().is_tripped());
        assert!(!second.fail_stop().is_tripped());

        let clone = first.clone();
        assert!(Arc::ptr_eq(first.fail_stop(), clone.fail_stop()));
        first.fail_stop().trip("first client failed");
        assert!(first.fail_stop().is_tripped());
        assert!(clone.fail_stop().is_tripped());
        assert!(!second.fail_stop().is_tripped());
    }

    /// A lagged ChainLock dispatch reads the switch once per run, so it is fixed for the
    /// client's life: only a change that keeps ChainLocks on or off is accepted.
    #[tokio::test]
    async fn update_config_rejects_a_chainlocks_switch_change() {
        async fn update(
            config: ClientConfig,
            chainlocks_enabled: Option<bool>,
        ) -> crate::error::Result<()> {
            let temp_dir = TempDir::new().unwrap();
            let config =
                config.without_filters().without_masternodes().with_storage_path(temp_dir.path());
            let wallet =
                Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
            let client =
                DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
                    .await
                    .expect("client construction must succeed");
            client.update_config(config.with_chainlocks_enabled(chainlocks_enabled)).await
        }

        let error = update(ClientConfig::regtest(), Some(true)).await.unwrap_err();
        assert!(error.to_string().contains("chainlocks_enabled"));
        update(ClientConfig::regtest(), Some(false)).await.unwrap();
        update(ClientConfig::mainnet(), Some(false)).await.unwrap();
        let error = update(ClientConfig::testnet(), Some(false)).await.unwrap_err();
        assert!(error.to_string().contains("chainlocks_enabled"));
    }

    /// Platform's queries and the masternode managers are set up when the client is created, so
    /// the masternode switch is fixed for the client's life.
    #[tokio::test]
    async fn update_config_rejects_a_masternodes_switch_change() {
        for enabled in [false, true] {
            let temp_dir = TempDir::new().unwrap();
            let mut config =
                ClientConfig::regtest().without_filters().with_storage_path(temp_dir.path());
            config.enable_masternodes = enabled;
            let wallet =
                Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
            let client =
                DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
                    .await
                    .expect("client construction must succeed");

            let mut switched = config.clone();
            switched.enable_masternodes = !enabled;
            let error = client.update_config(switched).await.unwrap_err();
            assert!(error.to_string().contains("enable_masternodes"));
            client.update_config(config).await.unwrap();
        }
    }

    #[tokio::test]
    async fn update_config_rejects_chain_setup_changes() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::new(Network::Devnet)
            .with_devnet(super::DevnetConfig::new("f6"))
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");

        let mut changed_chain_args = config.clone();
        changed_chain_args.chain_args = vec![(dash_params::ChainOption::LlmqChainLocks, None)];
        let error = client.update_config(changed_chain_args).await.unwrap_err();
        assert!(error.to_string().contains("chain_args"));

        let mut changed_devnet = config;
        changed_devnet.devnet = Some(super::DevnetConfig::new("other"));
        let error = client.update_config(changed_devnet).await.unwrap_err();
        assert!(error.to_string().contains("devnet"));
    }
}
