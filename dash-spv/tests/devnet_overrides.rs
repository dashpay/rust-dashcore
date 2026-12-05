//! The devnet overrides set process-wide `dashcore` globals. This file is its own test
//! binary, so setting them cannot change what the `dash-spv` unit tests see.

use std::sync::Arc;

use dash_spv::test_utils::MockNetworkManager;
use dash_spv::{ClientConfig, DashSpvClient, DevnetConfig, LLMQType, LlmqDevnetParams, Network};
use dashcore::sml::llmq_type::{
    devnet_chain_locks_type_override, devnet_isd_type_override, devnet_platform_type_override,
    llmq_devnet_params,
};
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::WalletManager;
use tempfile::TempDir;
use tokio::sync::RwLock;

async fn start_client(config: ClientConfig) {
    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
    DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![Arc::new(())])
        .await
        .expect("client construction must succeed");
}

// Each `dashcore` `OnceLock` accepts only one value per process, so all four slots
// are exercised here in one shot.
#[tokio::test]
async fn a_devnet_client_forwards_all_overrides() {
    let tmp = TempDir::new().unwrap();
    let devnet = DevnetConfig::new("alpha")
        .with_llmq_params(LlmqDevnetParams {
            size: 11,
            threshold: 7,
        })
        .with_chainlocks_type(LLMQType::Llmqtype100_67)
        .with_instantsend_dip0024_type(LLMQType::Llmqtype60_75)
        .with_platform_type(LLMQType::LlmqtypeDevnet);
    let config = ClientConfig::new(Network::Devnet)
        .without_filters()
        .without_masternodes()
        .with_storage_path(tmp.path())
        .with_devnet(devnet);

    start_client(config.clone()).await;

    let params = llmq_devnet_params();
    assert_eq!(params.size, 11);
    assert_eq!(params.threshold, 7);
    assert_eq!(devnet_chain_locks_type_override(), Some(LLMQType::Llmqtype100_67));
    assert_eq!(devnet_isd_type_override(), Some(LLMQType::Llmqtype60_75));
    assert_eq!(devnet_platform_type_override(), Some(LLMQType::LlmqtypeDevnet));

    // Re-applying the same config must be idempotent.
    let tmp = TempDir::new().unwrap();
    start_client(config.with_storage_path(tmp.path())).await;
}
