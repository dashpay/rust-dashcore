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
    use super::{ClientConfig, DashSpvClient};
    use crate::client::config::MempoolStrategy;
    use crate::test_utils::{
        masternode_list_engine, test_socket_address, MockNetworkManager, TestEventHandler,
    };
    use crate::Network;
    use crate::SyncEvent;
    use dashcore::bls_sig_utils::{BLSPublicKey, BLSSignature, BlsScheme, BlsSkBytes};
    use dashcore::hash_types::QuorumVVecHash;
    use dashcore::network::constants::NetworkExt;
    use dashcore::network::message::NetworkMessage;
    use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
    use dashcore::sml::llmq_type::network::NetworkLLMQExt;
    use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
    use dashcore::transaction::special_transaction::quorum_commitment::QuorumEntry;
    use dashcore::{InstantLock, QuorumHash};
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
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
        let tip = client.tip_header().await;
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

    /// A failed sync loop is stopped by a task of its own, and `stop` waits for
    /// it, so it no longer holds the storage once `stop` returns.
    #[tokio::test]
    async fn stop_waits_for_the_stop_of_a_failed_loop() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let client = offline_client(config).await;

        client.run().await.expect("client must start");
        client.network.close_network_events().await;

        timeout(Duration::from_secs(5), async {
            while client.detached_tasks.lock().await.is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the failed loop must be stopped by a detached task");

        client.stop().await;
        assert_eq!(Arc::strong_count(&client.storage), 1);
    }

    #[tokio::test]
    async fn a_run_during_a_clear_starts_on_the_wiped_storage() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::testnet().without_filters().with_storage_path(temp_dir.path());
        let client = offline_client(config).await;
        client.run().await.unwrap();

        timeout(Duration::from_secs(30), async {
            // `clear_storage` cannot return while this is held, so the run below overlaps it.
            let detached_tasks = client.detached_tasks.lock().await;
            let clearing = client.clone();
            let clearing = tokio::spawn(async move { clearing.clear_storage().await });
            while client.is_running() {
                assert!(!clearing.is_finished(), "the clear must stop the client");
                task::yield_now().await;
            }
            client.run().await.unwrap();
            assert!(!clearing.is_finished());
            drop(detached_tasks);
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

    /// What a downstream fixture does: a throwaway key signs a lock, the client's engine is
    /// given a synthetic quorum cycle holding that key, and the client's own InstantLock
    /// handling then accepts that key's locks and refutes any other key's.
    #[tokio::test]
    async fn installed_instant_lock_cycle_makes_the_client_verify_locks() {
        let network = Network::Mainnet;
        let llmq_type = network.isd_llmq_type();
        let quorum_hash = QuorumHash::from_byte_array([9; 32]);
        // The genesis block starts a DKG cycle, so the lock's cycle check passes without headers.
        let cyclehash = network.known_genesis_block_hash();
        let random_key =
            || BlsSkBytes::from_bytes(rand::random()).as_scheme(BlsScheme::Modern).canonicalize();
        let sign = |key: &BlsSkBytes, mut lock: InstantLock| {
            lock.cyclehash = cyclehash;
            let digest = lock.sign_id(llmq_type, quorum_hash, None).unwrap();
            lock.signature =
                key.as_scheme(BlsScheme::Modern).sign_digest(digest.as_byte_array()).unwrap();
            lock
        };

        let key = random_key().unwrap();
        let public_key = BLSPublicKey::from(key.as_scheme(BlsScheme::Modern).public_key().unwrap());
        let quorums = (0..llmq_type.active_quorum_count() as u16)
            .map(|index| {
                let mut quorum = QualifiedQuorumEntry::from(QuorumEntry {
                    version: 2,
                    llmq_type,
                    quorum_hash,
                    quorum_index: Some(index as i16),
                    signers: vec![true; 4],
                    valid_members: vec![true; 4],
                    quorum_public_key: public_key,
                    quorum_vvec_hash: QuorumVVecHash::all_zeros(),
                    threshold_sig: BLSSignature::from([0; 96]),
                    all_commitment_aggregated_signature: BLSSignature::from([0; 96]),
                });
                quorum.verified = LLMQEntryVerificationStatus::Verified;
                (index, quorum)
            })
            .collect();
        let genuine = sign(&key, InstantLock::dummy(0..1));
        let forged = sign(&random_key().unwrap(), InstantLock::dummy(1..2));

        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::mainnet().without_filters().with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(network)));
        let handler = Arc::new(TestEventHandler::new());
        let mut events = handler.subscribe_sync_events();
        let mut progress = handler.subscribe_progress();
        let client =
            DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![handler.clone()])
                .await
                .expect("client construction must succeed");

        masternode_list_engine(&client)
            .unwrap()
            .write()
            .await
            .install_test_instant_lock_cycle(cyclehash, quorums);
        client.run().await.expect("client must start");

        // Messages are handled in order: had the forged lock verified, its event would come first.
        for lock in [&forged, &genuine] {
            client
                .network
                .inject(test_socket_address(1), NetworkMessage::ISLock(lock.clone()))
                .await;
        }
        let verified = timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(SyncEvent::InstantLockReceived {
                    instant_lock,
                    validated,
                }) = events.recv().await
                {
                    return (instant_lock.txid, validated);
                }
            }
        })
        .await
        .expect("the genuine lock must verify");
        assert_eq!(verified, (genuine.txid, true));
        // The forged lock is refuted by a held quorum, not parked awaiting quorum data.
        timeout(
            Duration::from_secs(10),
            progress.wait_for(|progress| {
                progress.instantsend().is_ok_and(|i| i.invalid() == 1 && i.pending() == 0)
            }),
        )
        .await
        .expect("the forged lock must be counted invalid")
        .unwrap();
        client.stop().await;
    }
}
