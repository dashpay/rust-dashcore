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
    use crate::storage::{
        BlockHeaderStorage, FilterHeaderStorage, FilterStorage, PersistentFilterHeaderStorage,
        PersistentStorage,
    };
    use crate::test_utils::{test_socket_address, MockNetworkManager};
    use crate::types::HashedBlockHeader;
    use crate::Network;
    use dashcore::hash_types::FilterHeader;
    use dashcore::{BlockHash, Header};
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::test_utils::{MockWallet, MOCK_WALLET_ID};
    use key_wallet_manager::{WalletInterface, WalletManager};
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use test_case::test_case;
    use tokio::sync::RwLock;
    use tokio::time::{sleep, timeout};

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
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client =
            DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
                .await
                .expect("client construction must succeed");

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

    /// A client whose wallet is synced to `synced`, with the headers of blocks 1 to 9, which it
    /// returns, and the filters and filter headers of one peer up to there.
    async fn client_with_filters(
        path: &Path,
        synced: u32,
    ) -> (DashSpvClient<MockWallet, MockNetworkManager>, Vec<Header>) {
        let config = ClientConfig::regtest().without_masternodes().with_storage_path(path);
        let mut wallet = MockWallet::new();
        wallet.update_wallet_synced_height(&MOCK_WALLET_ID, synced);
        let wallet = Arc::new(RwLock::new(wallet));
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");
        let blocks = Header::dummy_batch(1..10);
        {
            let mut storage = client.storage.lock().await;
            let headers: Vec<_> = blocks.iter().map(HashedBlockHeader::from).collect();
            storage.store_headers_at_height(&headers, 1).await.unwrap();
            let headers = FilterHeader::dummy_batch(1..11);
            storage.store_filter_headers_at_height(&headers, 0).await.unwrap();
            for height in 0..10 {
                storage.store_filter(height, &[1]).await.unwrap();
            }
        }
        client.record.note_sender(0, test_socket_address(1)).await;
        (client, blocks)
    }

    /// While a file cannot be deleted, a wrong filter header stays, and the client does not start with
    /// it. Nothing is lost then, as the files go from the highest down and this is the highest.
    #[tokio::test]
    async fn a_wrong_filter_header_that_cannot_be_dropped_keeps_the_client_stopped() {
        let temp_dir = TempDir::new().unwrap();
        let (client, blocks) = client_with_filters(temp_dir.path(), 0).await;
        client.run().await.unwrap();
        // It has the name of the last file, but is none.
        let stuck = temp_dir.path().join("filters/segment_000001.dat");
        fs::create_dir_all(&stuck).unwrap();

        client.record.note_rejected(7, blocks[6].block_hash()).await;
        client.stop().await;
        assert!(client.run().await.is_err());

        {
            let storage = client.storage.lock().await;
            assert_eq!(storage.get_tip_height().await, Some(9));
            assert_eq!(storage.get_filter_tip_height().await.unwrap(), Some(9));
            assert_eq!(storage.filter_tip_height().await.unwrap(), 9);
        }
        fs::remove_dir(&stuck).unwrap();
        client.run().await.unwrap();
        assert!(client.record.rejected().await.is_empty());
        client.stop().await;
        let storage = client.storage.lock().await;
        assert_eq!(storage.get_tip_height().await, Some(9));
        assert_eq!(storage.get_filter_tip_height().await.unwrap(), None);
    }

    /// The filters and filter headers go from the first ones on that the liar sent for blocks not
    /// scanned yet, or all of them if that is the genesis block.
    #[test_case(0, None, false; "nothing is scanned")]
    #[test_case(3, Some(3), false; "the wallet is within what the liar sent")]
    #[test_case(6, Some(6), false; "the wallet is just below")]
    #[test_case(3, Some(3), true; "the client was stopped first")]
    #[tokio::test]
    async fn a_wrong_filter_header_is_dropped_with_the_filters(
        synced: u32,
        tip: Option<u32>,
        is_stopped_first: bool,
    ) {
        let temp_dir = TempDir::new().unwrap();
        let (client, blocks) = client_with_filters(temp_dir.path(), synced).await;
        client.run().await.unwrap();
        let loop_id = client.sync_loop.lock().await.as_ref().unwrap().id;
        // One of a block that a fork replaced since says nothing about the chain.
        client.record.note_rejected(2, BlockHash::dummy(99)).await;
        client.record.note_rejected(7, blocks[6].block_hash()).await;
        if is_stopped_first {
            client.stop().await;
            // Also if the app ends here.
            let saved = PersistentFilterHeaderStorage::open(temp_dir.path()).await.unwrap();
            assert_eq!(saved.get_filter_tip_height().await.unwrap(), tip);
        }
        client.handle_wrong_filter_header(loop_id).await.unwrap();
        client.run().await.unwrap();
        client.stop().await;

        let storage = client.storage.lock().await;
        assert_eq!(storage.get_filter_tip_height().await.unwrap(), tip);
        assert_eq!(storage.filter_start_height().await, tip.map(|_| 0));
        assert_eq!(storage.filter_tip_height().await.unwrap(), tip.unwrap_or(0));
        assert!(client.record.is_distrusted(test_socket_address(1)).await);
        assert_eq!(client.network.banned_peers().await, [test_socket_address(1)]);
        assert!(client.record.rejected().await.is_empty());
    }

    /// If the liar also sent the lowest filter header of all, above genesis, that goes too, also when
    /// its blocks are scanned. No older batch could end at it.
    #[test_case(1, None; "the liar sent it")]
    #[test_case(2, Some(6); "another peer sent it")]
    #[tokio::test]
    async fn a_wrong_first_filter_header_goes_with_its_sender(first: u8, tip: Option<u32>) {
        let temp_dir = TempDir::new().unwrap();
        let (client, blocks) = client_with_filters(temp_dir.path(), 6).await;
        {
            let mut storage = client.storage.lock().await;
            storage.clear_filter_headers().await.unwrap();
            let headers = FilterHeader::dummy_batch(3..11);
            storage.store_filter_headers_at_height(&headers, 2).await.unwrap();
        }
        client.record.note_sender(2, test_socket_address(first)).await;
        client.record.note_sender(5, test_socket_address(1)).await;
        client.run().await.unwrap();

        client.record.note_rejected(8, blocks[7].block_hash()).await;
        client.stop().await;

        let storage = client.storage.lock().await;
        assert_eq!(storage.get_filter_tip_height().await.unwrap(), tip);
        assert_eq!(storage.get_filter_start_height().await, tip.map(|_| 2));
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
}
