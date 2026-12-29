//! Shared dashd test context for integration tests.
//!
//! Provides `DashdTestContext` which encapsulates the common setup logic for
//! launching a dashd node with a pre-built blockchain and loading wallet data.

use std::net::SocketAddr;

use tempfile::TempDir;
use tracing::info;

use super::front;
use super::fs_helpers::RetainFailedSetup;
use super::{DashCoreNode, TestChain, WalletFile, retain_test_dir};

/// Shared test infrastructure for dashd integration tests.
///
/// Manages a dashd node instance backed by a copied blockchain directory,
/// along with the expected chain height and a pre-loaded wallet file.
pub struct DashdTestContext {
    /// The managed dashd process.
    pub node: DashCoreNode,
    /// The P2P address the client dials: dashd's, or with `DASHD_FRONT=rdashd` that of the rdashd
    /// in front of it.
    pub addr: SocketAddr,
    /// Block height at startup (before any test-generated blocks).
    pub initial_height: u32,
    /// Pre-loaded wallet data from the test blockchain directory.
    pub wallet: WalletFile,
    /// Whether the dashd binary supports the `generatetoaddress` RPC.
    pub supports_mining: bool,
    /// Temporary directory containing the blockchain data.
    datadir: TempDir,
}

impl DashdTestContext {
    /// Create a new dashd test context for the given chain variant.
    ///
    /// Returns `None` if `SKIP_DASHD_TESTS` is set. Panics if the variant
    /// directory is not available under `DASHD_TEST_DATA` or if dashd fails
    /// to start.
    pub async fn new(chain: TestChain) -> Option<Self> {
        Self::new_with_args(chain, Vec::new()).await
    }

    /// Like [`new`](Self::new), with extra `dashd` arguments appended after the defaults. For a
    /// single-valued option the later value wins; list options such as `-debug` accumulate.
    pub async fn new_with_args(chain: TestChain, extra_args: Vec<String>) -> Option<Self> {
        if std::env::var("SKIP_DASHD_TESTS").is_ok() {
            eprintln!("Skipping dashd integration test (SKIP_DASHD_TESTS is set)");
            return None;
        }

        let datadir = TempDir::new().expect("failed to create temp dir");
        let mut node = DashCoreNode::on_chain_copy(chain, datadir.path())
            .unwrap_or_else(|| panic!("DASHD_TEST_DATA/{} not found", chain.variant_dir()))
            .with_wallet("wallet")
            .with_extra_args(extra_args);

        let wallet = WalletFile::from_json(datadir.path(), "wallet");
        info!(
            "Loaded '{}' wallet: {} transactions, {} UTXOs, balance: {:.8} DASH",
            wallet.wallet_name, wallet.transaction_count, wallet.utxo_count, wallet.balance
        );

        let mut failed_setup = RetainFailedSetup::new();
        failed_setup.add(datadir.path(), format!("dashd-{}", node.p2p_port()));
        let mut addr = node.start().await;
        info!("DashCoreNode started at {}", addr);

        // Load a separate wallet for mining so coinbase rewards don't pollute
        // the test wallet's address space (the "wallet" wallet and SPV wallet
        // share the same mnemonic).
        node.ensure_wallet("default");
        info!("Mining wallet 'default' ready");

        let initial_height = node.get_block_count();
        info!("Dashd has {} blocks", initial_height);

        let supports_mining = node.supports_mining();
        if !supports_mining {
            info!("RPC miner not available (tests requiring block generation will be skipped)");
        }

        if front::wanted() {
            addr = node.start_front(Some(chain), Vec::new()).await;
            info!("The client's peer is the rdashd at {}", addr);
        }

        failed_setup.disarm();
        Some(DashdTestContext {
            node,
            addr,
            initial_height,
            wallet,
            supports_mining,
            datadir,
        })
    }

    /// Another wallet exported with the blockchain data, e.g. `"default"`, the
    /// generator's mining wallet.
    pub fn wallet_file(&self, wallet_name: &str) -> WalletFile {
        WalletFile::from_json(self.datadir.path(), wallet_name)
    }
}

impl Drop for DashdTestContext {
    fn drop(&mut self) {
        let label = format!("dashd-{}", self.addr.port());
        retain_test_dir(self.datadir.path(), &label);
    }
}
