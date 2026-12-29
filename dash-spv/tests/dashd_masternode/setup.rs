use std::time::{Duration, Instant};

use dash_mnlist::ListView;
use dash_spv::client::anchor::Phase;
use dash_spv::client::chain::MnRequestLog;
use dash_spv::client::mn_status::MnStatus;
use dash_spv::network::NetworkEvent;
use dash_spv::test_utils::{
    assert_no_dial_of_the_other_network, chain_args, create_test_wallet, find_available_port,
    init_test_logging, next_unused_receive_address, retain_test_dir, MasternodeTestContext,
    SuiteNetwork, TestEventHandler,
};
use dash_spv::{
    client::{ClientConfig, DashSpvClient},
    LoggingGuard, Network, SyncEvent, SyncProgress,
};
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::{WalletEvent, WalletId, WalletManager};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::{broadcast, watch, RwLock};
use tokio::time;

/// Timeout for masternode sync tests (masternode sync takes longer than wallet sync).
pub(super) const SYNC_TIMEOUT: u64 = 60;

pub(super) type TestClient = DashSpvClient<WalletManager<ManagedWalletInfo>, crate::Net>;

pub(super) struct ClientHandle {
    pub(super) client: TestClient,
    pub(super) progress_receiver: watch::Receiver<SyncProgress>,
    pub(super) sync_event_receiver: broadcast::Receiver<SyncEvent>,
    pub(super) wallet_event_receiver: broadcast::Receiver<WalletEvent>,
    pub(super) _network_event_receiver: broadcast::Receiver<NetworkEvent>,
}

impl ClientHandle {
    pub(super) async fn run(&mut self) {
        tracing::info!("Starting client...");
        self.client.run().await.expect("client run failed");
    }

    pub(super) async fn stop(&mut self) {
        tracing::info!("Stopping client...");
        self.client.stop().await;
    }

    /// Shuts the client down and awaits its final saves, before it drops.
    pub(super) async fn shutdown(self) {
        tracing::info!("Shutting the client down...");
        self.client.shutdown().await.expect("client shutdown failed");
    }

    /// The masternode owner's status, once the running client has linked it.
    pub(super) async fn mn_status(&self) -> watch::Receiver<MnStatus> {
        let deadline = Instant::now() + Duration::from_secs(SYNC_TIMEOUT);
        loop {
            if let Some(status) = dash_spv::test_utils::masternode_status(&self.client).await {
                return status;
            }
            assert!(Instant::now() < deadline, "the masternode owner was never linked");
            time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The owner's newest list, once it holds one.
    pub(super) async fn list(&self) -> ListView {
        let mut status = self.mn_status().await;
        let listed = status.wait_for(|s| s.snapshot.list.is_some());
        let listed = time::timeout(Duration::from_secs(SYNC_TIMEOUT), listed)
            .await
            .expect("the owner holds a list")
            .expect("the owner runs");
        listed.snapshot.list.clone().expect("listed")
    }

    /// Returns once [`check_masternode_list`](dash_spv::DashSpvClient::check_masternode_list)
    /// passes. Headers and masternodes reach `Synced` each at its own time, in either order.
    pub(super) async fn wait_for_current_list(&self) {
        let mut last = Ok(());
        let current = time::timeout(Duration::from_secs(SYNC_TIMEOUT), async {
            loop {
                last = self.client.check_masternode_list().await;
                if last.is_ok() {
                    return;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        if current.is_err() {
            let progress = self.progress_receiver.borrow();
            panic!(
                "the masternode list is not current: {last:?}; headers {:?}, masternodes {:?}",
                progress.headers().map(|h| h.state()),
                progress.masternodes().map(|m| m.state()),
            );
        }
    }
}

/// SPV-specific test context wrapping the masternode network infrastructure.
///
/// Storage and blockchain directories are cleaned up on drop.
/// Set `DASHD_TEST_RETAIN_DIR` to a directory path to retain logs and storage for failed tests.
pub(super) struct TestContext {
    pub(super) mn_ctx: MnNetwork,
    pub(super) storage_path: PathBuf,
    _storage_dir: TempDir,
    log_guard: Option<LoggingGuard>,
}

impl TestContext {
    pub(super) async fn new(controller_only: bool) -> Option<Self> {
        let storage_dir = TempDir::new().expect("Failed to create temp directory");
        let log_guard = init_test_logging(storage_dir.path().join("logs"));

        let mn_ctx = MasternodeTestContext::new(controller_only).await?;
        let storage_path = storage_dir.path().to_path_buf();

        eprintln!(
            "TestContext: addr={}, blocks={}, data={}",
            mn_ctx.controller_addr,
            mn_ctx.expected_height,
            storage_path.display(),
        );

        Some(TestContext {
            mn_ctx: MnNetwork(Some(mn_ctx)),
            storage_path,
            _storage_dir: storage_dir,
            log_guard: Some(log_guard),
        })
    }

    pub(super) fn storage_path(&self) -> &Path {
        &self.storage_path
    }

    /// Runs `f` with the masternode network on the blocking pool, under the test's log
    /// subscriber, so the client keeps the test's current-thread runtime while dashd's RPCs block.
    pub(super) async fn blocking<R, F>(&mut self, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(&mut MasternodeTestContext) -> R + Send + 'static,
    {
        let mut mn = self.mn_ctx.0.take().expect(LENT);
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let (mn, out) = tokio::task::spawn_blocking(move || {
            let out = tracing::dispatcher::with_default(&dispatch, || f(&mut mn));
            (mn, out)
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()));
        self.mn_ctx.0 = Some(mn);
        out
    }
}

const LENT: &str = "the masternode network is lent to the blocking pool";

/// The masternode network, away on the blocking pool while [`TestContext::blocking`] runs.
pub(super) struct MnNetwork(Option<MasternodeTestContext>);

impl Deref for MnNetwork {
    type Target = MasternodeTestContext;

    fn deref(&self) -> &MasternodeTestContext {
        self.0.as_ref().expect(LENT)
    }
}

impl DerefMut for MnNetwork {
    fn deref_mut(&mut self) -> &mut MasternodeTestContext {
        self.0.as_mut().expect(LENT)
    }
}

impl Drop for TestContext {
    fn drop(&mut self) {
        drop(self.log_guard.take());
        retain_test_dir(&self.storage_path, "spv");
        let logs = self.storage_path.join("logs");
        assert_no_dial_of_the_other_network(!env!("CARGO_CRATE_NAME").ends_with("_legacy"), &logs);
    }
}

/// Wait for the controller to confirm an IS lock for `txid`. Matches Dash
/// Core's `wait_for_instantlock` pattern from `test_framework.py`: one initial
/// mocktime bump to kick the MN scheduler, then poll `getrawtransaction` on
/// real time only.
///
/// We must NOT advance mocktime inside the poll loop. `CSigSharesManager` runs
/// `SendMessages` and `Cleanup` on a dedicated 100ms real-time thread
/// (`HousekeepingThreadMain` in `llmq/signing_shares.cpp`), but the session
/// timeout inside `Cleanup` reads `GetTime<std::chrono::seconds>()`, which
/// returns mocktime when set. Bumping mocktime in the poll loop expires the
/// `SESSION_NEW_SHARES_TIMEOUT` (60s mocktime) in a few real seconds, long
/// before real-time p2p can propagate enough sigshares between the 4 MNs to
/// reach threshold.
pub(super) async fn wait_for_controller_islock(
    ctx: &mut TestContext,
    txid: &dashcore::Txid,
    timeout_secs: u64,
) {
    ctx.blocking(|mn| mn.bump_mocktime(30)).await;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let txid = *txid;
    loop {
        let locked = ctx
            .blocking(move |mn| {
                let raw = mn
                    .controller
                    .try_rpc_call("getrawtransaction", &[txid.to_string().into(), 1.into()]);
                raw.and_then(|raw| raw.get("instantlock").and_then(|v| v.as_bool()))
            })
            .await;
        if locked.unwrap_or(false) {
            return;
        }
        assert!(Instant::now() < deadline, "Controller never IS-locked txid {}", txid);
        time::sleep(Duration::from_millis(200)).await;
    }
}

/// A regtest client on `mn`'s chain parameters, with the controller its only peer.
pub(super) fn create_mn_test_config(
    storage_path: PathBuf,
    mn: &MasternodeTestContext,
) -> ClientConfig {
    let mut config =
        ClientConfig::regtest().with_storage_path(storage_path).with_chainlocks_enabled(Some(true));
    config.chain_args = chain_args(&mn.metadata.dashd_extra_args);
    config.peers.clear();
    config.add_peer(mn.controller_addr);
    config
}

/// Create a dummy wallet (masternode sync doesn't need real wallet data).
pub(super) fn create_dummy_wallet() -> Arc<RwLock<WalletManager<ManagedWalletInfo>>> {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let (wallet, _) = create_test_wallet(mnemonic, Network::Regtest);
    wallet
}

/// Create a wallet from the pre-generated controller wallet's mnemonic.
///
/// Using the same mnemonic as the dashd controller wallet means the SPV wallet
/// derives the same addresses, so any `send_to_address` call routed through the
/// controller lands in the SPV wallet as well.
pub(super) fn create_wallet_from_controller(
    mn_ctx: &MasternodeTestContext,
) -> (Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId) {
    create_test_wallet(&mn_ctx.wallet.mnemonic, Network::Regtest)
}

pub(super) async fn receive_address(
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallet_id: &WalletId,
) -> dashcore::Address {
    next_unused_receive_address(wallet, wallet_id).await
}

pub(super) async fn create_client(
    config: &ClientConfig,
    wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
) -> ClientHandle {
    let handler = Arc::new(TestEventHandler::new());
    let progress_receiver = handler.subscribe_progress();
    let sync_event_receiver = handler.subscribe_sync_events();
    let wallet_event_receiver = handler.subscribe_wallet_events();
    let _network_event_receiver = handler.subscribe_network_events();

    let client = crate::Net::client(config.clone(), wallet, vec![handler])
        .await
        .expect("Failed to create client");

    ClientHandle {
        client,
        progress_receiver,
        sync_event_receiver,
        wallet_event_receiver,
        _network_event_receiver,
    }
}

/// Built and started. Use [`create_client`] plus [`ClientHandle::run`] instead when
/// the test needs to look at the client before it touches the network.
pub(super) async fn create_and_start_client(
    config: &ClientConfig,
    wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
) -> ClientHandle {
    let mut handle = create_client(config, wallet).await;
    handle.run().await;
    handle
}

/// The owner's status once it is Established, its list at `tip` and nothing owed. The owner
/// publishes an input's snapshot and its `owed` in two status updates (BL-1137, the owner's
/// two-step status publication), so this can wake on a new snapshot beside the previous input's
/// `owed`: [`owes_nothing`] reads it again.
pub(super) async fn settled(handle: &ClientHandle, tip: u32) -> MnStatus {
    let mut status = handle.mn_status().await;
    let settled = status.wait_for(|s| {
        s.phase == Phase::Established
            && s.owed == 0
            && s.snapshot.list.as_ref().is_some_and(|l| l.height == tip)
    });
    if let Ok(settled) = time::timeout(Duration::from_secs(SYNC_TIMEOUT), settled).await {
        return settled.expect("the owner runs").clone();
    }
    panic!("the owner settles at {tip}, owing nothing: {:?}", status.borrow());
}

/// How long the owner's status stays unchanged before [`owes_nothing`] reads it.
const QUIET: Duration = Duration::from_secs(2);

/// [`settled`]'s claim on a later status: once the status has not changed for [`QUIET`], the
/// owner is still Established with its list at `tip`, and still owes nothing.
pub(super) async fn owes_nothing(handle: &ClientHandle, tip: u32) -> MnStatus {
    let mut status = handle.mn_status().await;
    status.borrow_and_update();
    let deadline = Instant::now() + Duration::from_secs(SYNC_TIMEOUT);
    while let Ok(changed) = time::timeout(QUIET, status.changed()).await {
        changed.expect("the owner runs");
        status.borrow_and_update();
        assert!(Instant::now() < deadline, "the owner's status goes quiet");
    }
    let quiet = status.borrow().clone();
    assert!(
        quiet.phase == Phase::Established
            && quiet.owed == 0
            && quiet.snapshot.list.as_ref().is_some_and(|l| l.height == tip),
        "a later status still owes nothing at {tip}: {quiet:?}"
    );
    quiet
}

/// `config` with its only peer a local port nothing listens on.
pub(super) fn refused(config: &ClientConfig) -> ClientConfig {
    let mut config = config.clone();
    config.peers.clear();
    config.add_peer(format!("127.0.0.1:{}", find_available_port()).parse().expect("an address"));
    config
}

/// A client on `config` recording into `log`, run.
pub(super) async fn restarted(config: &ClientConfig, log: &MnRequestLog) -> ClientHandle {
    let mut handle = create_client(config, create_dummy_wallet()).await;
    handle.client.set_mn_request_log(log.clone());
    handle.run().await;
    handle
}
