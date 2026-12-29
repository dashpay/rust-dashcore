//! Simple header synchronization example.

use dash_spv::network::RouterDeps;
use dash_spv::{init_console_logging, ClientConfig, DashSpvClient, LevelFilter};
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;

use key_wallet_manager::WalletManager;
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging
    let _logging_guard = init_console_logging(LevelFilter::INFO)?;

    // Create a simple configuration
    let config = ClientConfig::mainnet()
        .with_storage_path("./.tmp/simple-sync-example-storage")
        .without_filters() // Skip filter sync for this example
        .without_masternodes(); // Skip masternode sync for this example

    // Create wallet manager
    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));

    // Create the client
    let client = DashSpvClient::with_router(config, RouterDeps::new(), wallet, vec![]).await?;

    println!("Starting header synchronization...");

    // Sync in the background until Ctrl-C. The shutdown runs after an error too.
    let ran: Result<(), Box<dyn std::error::Error>> = async {
        client.run().await?;
        Ok(tokio::signal::ctrl_c().await?)
    }
    .await;
    let shut = client.shutdown().await;
    ran?;
    shut?;

    println!("Done!");
    Ok(())
}
