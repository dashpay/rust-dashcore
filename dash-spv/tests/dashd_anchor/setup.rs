use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dash_spv::client::anchor::Phase;
use dash_spv::client::mn_status::MnStatus;
use dash_spv::client::{ClientConfig, DashSpvClient};
use dash_spv::network::RouterDeps;
use dash_spv::test_utils::{
    create_test_wallet, find_available_port, init_test_logging, retain_test_dir, DashCoreConfig,
    DashCoreNode, NodeImpl, SpvStore, TestEventHandler,
};
use dash_spv::{LoggingGuard, Network, ProgressPercentage, SyncProgress, SyncState};
use dashcore::Address;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::WalletManager;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::time;

pub(super) const TIMEOUT: Duration = Duration::from_secs(180);

/// How long the owner's status stays unchanged before `settled` reads it again.
const QUIET: Duration = Duration::from_secs(2);

pub(super) type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>>;

/// A client's storage and logs, retained on failure under `DASHD_TEST_RETAIN_DIR`.
pub(super) struct Storage {
    pub(super) dir: TempDir,
    _log_guard: LoggingGuard,
}

impl Storage {
    pub(super) fn new() -> Self {
        let dir = TempDir::new().expect("a temp dir");
        let _log_guard = init_test_logging(dir.path().join("logs"));
        Storage {
            dir,
            _log_guard,
        }
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        retain_test_dir(self.dir.path(), "spv");
    }
}

/// Whether `SKIP_DASHD_TESTS` is set.
fn skip() -> bool {
    if std::env::var("SKIP_DASHD_TESTS").is_ok() {
        eprintln!("Skipping dashd integration test (SKIP_DASHD_TESTS is set)");
        return true;
    }
    false
}

/// A fresh dashd on Core's default regtest, its chain only the genesis block, in `datadir`;
/// `None` with `SKIP_DASHD_TESTS` set or for a node with no RPC miner.
pub(super) async fn fresh_node(datadir: &Path) -> Option<(DashCoreNode, SocketAddr)> {
    if skip() {
        return None;
    }
    let node_impl = NodeImpl::from_env();
    let path = node_impl.binary().unwrap_or_else(|missing| panic!("{missing}"));
    let mut node = DashCoreNode::with_config(DashCoreConfig {
        node_impl,
        ..DashCoreConfig::new(
            path,
            datadir.to_path_buf(),
            find_available_port(),
            find_available_port(),
        )
    });
    let addr = node.start().await;
    if !node.supports_mining() {
        return None;
    }
    assert_eq!(node.get_block_count(), 0, "a fresh chain");
    Some((node, addr))
}

/// Mines until `node`'s tip is `height`.
pub(super) fn mine_to(node: &DashCoreNode, height: u32) {
    let count = height.checked_sub(node.get_block_count()).expect("a tip below the target");
    node.generate_blocks(u64::from(count), &Address::dummy(dashcore::Network::Regtest, 0));
    assert_eq!(node.get_block_count(), height);
}

/// A regtest client on `storage`, `peer` its only peer.
pub(super) fn config(storage: PathBuf, peer: SocketAddr) -> ClientConfig {
    let mut config = ClientConfig::regtest().with_storage_path(storage);
    config.peers.clear();
    config.add_peer(peer);
    config
}

pub(super) struct ClientHandle {
    pub(super) client: TestClient,
    pub(super) progress: watch::Receiver<SyncProgress>,
}

impl ClientHandle {
    pub(super) async fn new(config: &ClientConfig) -> Self {
        let handler = Arc::new(TestEventHandler::new());
        let progress = handler.subscribe_progress();
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon about";
        let (wallet, _) = create_test_wallet(mnemonic, Network::Regtest);
        let client =
            DashSpvClient::with_router(config.clone(), RouterDeps::new(), wallet, vec![handler])
                .await
                .expect("the client builds");
        ClientHandle {
            client,
            progress,
        }
    }

    pub(super) async fn run(&mut self) {
        self.client.run().await.expect("the client runs");
    }

    /// Shuts the client down; its storage directory opens again once this returns.
    pub(super) async fn shutdown(self) {
        self.client.shutdown().await.expect("the client shuts down");
    }

    /// Waits until the headers and filter headers are synced at `tip`.
    pub(super) async fn synced_at(&mut self, tip: u32) {
        let synced = self.progress.wait_for(|p| {
            let at = |state: SyncState, height: u32| state == SyncState::Synced && height == tip;
            p.headers().is_ok_and(|h| at(h.state(), h.current_height()))
                && p.filter_headers().is_ok_and(|f| at(f.state(), f.current_height()))
        });
        if let Ok(synced) = time::timeout(TIMEOUT, synced).await {
            synced.expect("the progress channel");
            return;
        }
        panic!("synced at {tip}: {:?}", self.progress.borrow());
    }

    /// The owner's status once it is Established, its tip at `tip`, nothing owed and, from
    /// DIP0003 on, its list at `tip`; read again once the status has not changed for [`QUIET`].
    /// The owner publishes an input's snapshot and its `owed` in two status updates (BL-1137, the
    /// owner's two-step status publication), so the first status that matches can carry the
    /// previous input's `owed`.
    pub(super) async fn settled(&self, tip: u32) -> MnStatus {
        let list_at = (tip >= self.client.llmq_config().dip3_height()).then_some(tip);
        let deadline = time::Instant::now() + TIMEOUT;
        let mut status = loop {
            if let Some(status) = dash_spv::test_utils::masternode_status(&self.client).await {
                break status;
            }
            assert!(time::Instant::now() < deadline, "the masternode owner was never linked");
            time::sleep(Duration::from_millis(100)).await;
        };
        let is_settled = |s: &MnStatus| {
            s.phase == Phase::Established
                && s.owed == 0
                && s.snapshot.tip.is_some_and(|t| t.height == tip)
                && s.snapshot.list.as_ref().map(|l| l.height) == list_at
        };
        if time::timeout_at(deadline, status.wait_for(is_settled)).await.is_err() {
            panic!("the owner settles at {tip}: {:?}", status.borrow());
        }
        status.borrow_and_update();
        while let Ok(changed) = time::timeout(QUIET, status.changed()).await {
            changed.expect("the owner runs");
            status.borrow_and_update();
            assert!(time::Instant::now() < deadline, "the owner's status goes quiet");
        }
        let quiet = status.borrow().clone();
        assert!(is_settled(&quiet), "a later status is still settled at {tip}: {quiet:?}");
        quiet
    }
}

/// The stopped client's store at `root`.
pub(super) fn store(root: &Path) -> SpvStore {
    SpvStore::open(root).expect("the SPV store reopens after a stop")
}
