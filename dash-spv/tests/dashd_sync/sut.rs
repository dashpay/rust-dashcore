use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dash_spv::client::config::MempoolStrategy;
use dash_spv::network::NetworkEvent;
use dash_spv::test_utils::{create_test_wallet, next_unused_receive_address, SYNC_TIMEOUT};
use dash_spv::{Network, ProgressPercentage, SyncProgress, SyncState};
use dashcore::{Address, BlockHash, Transaction, Txid};
use futures::future::join_all;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::{WalletId, WalletManager};
use tempfile::TempDir;
use tokio::sync::{broadcast, RwLock};

use super::helpers;
use super::rdashd_sut::RdashdSpv;
use super::setup::{
    client_has_transaction, create_and_start_client, create_test_config, ClientHandle, TestContext,
};

/// Backend selected by `SPV_IMPL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SpvImpl {
    InProcess,
    Rdashd(PathBuf),
}

impl SpvImpl {
    pub(super) fn from_env() -> Self {
        let spv_impl = std::env::var("SPV_IMPL").ok();
        let rdashd_path = std::env::var("RDASHD_PATH").ok();
        let dashd_front = std::env::var("DASHD_FRONT").ok();
        parse_spv_impl(spv_impl.as_deref(), rdashd_path.as_deref(), dashd_front.as_deref())
            .unwrap_or_else(|e| panic!("{e}"))
    }

    pub(super) fn is_rdashd(&self) -> bool {
        matches!(self, Self::Rdashd(_))
    }
}

fn parse_spv_impl(
    spv_impl: Option<&str>,
    rdashd_path: Option<&str>,
    dashd_front: Option<&str>,
) -> Result<SpvImpl, String> {
    match spv_impl {
        None | Some("dash-spv") => Ok(SpvImpl::InProcess),
        Some("rdashd") => {
            if let Some(front) = dashd_front.filter(|v| !v.is_empty()) {
                return Err(format!(
                    "SPV_IMPL=rdashd cannot be combined with DASHD_FRONT={front:?}; unset DASHD_FRONT"
                ));
            }
            let Some(path) = rdashd_path.filter(|v| !v.is_empty()) else {
                return Err(
                    "SPV_IMPL=rdashd requires RDASHD_PATH to be set (no fallback binary lookup)"
                        .to_owned(),
                );
            };
            Ok(SpvImpl::Rdashd(PathBuf::from(path)))
        }
        Some(other) => {
            Err(format!("SPV_IMPL must be unset, `dash-spv`, or `rdashd`, got {other:?}"))
        }
    }
}

/// Every test in `dashd_sync` that stays in-process under `SPV_IMPL=rdashd`, with its reason.
pub(super) const RDASHD_OUT: &[(&str, &str)] = &[
    (
        "tests_basic::test_sync_wallet_paid_past_the_gap_window_in_one_transaction",
        "needs WalletManager::take_persistence_receiver (TransactionDetected/BlockProcessed records); no RPC equivalent",
    ),
    (
        "tests_basic::sync_with_one_credit_per_manager",
        "scopes SUBSCRIPTION_CAP in-process and reads progress.blocks().downloaded()/processed(); no RPC equivalent",
    ),
    (
        "tests_basic::test_wallet_sync",
        "needs client.latest_coinbase(); no RPC equivalent and rdashd runs masternode sync",
    ),
    (
        "tests_basic::test_empty_wallet_manager_no_spurious_rescan",
        "needs SyncEvent::FiltersSyncComplete stream; no RPC equivalent",
    ),
    (
        "tests_restart::test_sync_restart_consistency",
        "needs NetworkEvent delivery after stop and corrupts on-disk header segments to assert StorageError::Corruption; no RPC equivalent",
    ),
    (
        "tests_restart::test_sync_with_multiple_restarts",
        "needs SyncEvent progress stream to pick restart points; no RPC equivalent",
    ),
    (
        "tests_restart::test_sync_restarts_same_client",
        "needs run() after stop() on one client object and SyncEvent::SyncComplete; no RPC equivalent",
    ),
    (
        "tests_restart::test_clear_storage_stops_running_client",
        "needs client.clear_storage(), is_running() and tip_header(); no RPC equivalent",
    ),
    (
        "tests_disconnect::test_sync_with_peer_disconnection",
        "picks disconnect points from the SyncEvent progress stream; no RPC equivalent",
    ),
    (
        "tests_disconnect::test_sync_with_peer_disconnection_non_exclusive",
        "needs a non-exclusive configured peer (-connect is exclusive in SPV mode) and the SyncEvent stream",
    ),
    (
        "tests_fork::test_sync_follows_reorg",
        "signs with the client wallet (build_and_sign), reads ChainTruncated events, PeerTracker and tip_header(); no RPC equivalent",
    ),
    (
        "tests_stall::test_sync_keeps_a_peer_frozen_mid_sync",
        "picks the freeze point from the SyncEvent progress stream; no RPC equivalent",
    ),
    (
        "tests_stall::test_filter_sync_passes_frozen_peers",
        "freezes peers on SyncEvent::FilterHeadersStored and reads progress.filters().stored_height(); no RPC equivalent",
    ),
    (
        "tests_handshake::handshake_matches_core_outbound_against_dashd",
        "sets TransportPreference::V1Only through a sole Relay peer and asserts PeerTracker.connected == 1; no RPC equivalent",
    ),
    (
        "tests_handshake::k4_takes_our_ping_and_pong_in_either_order",
        "needs no client",
    ),
    (
        "tests_handshake::k4_names_a_missing_ping",
        "needs no client",
    ),
    (
        "tests_handshake::handshake_completes_over_v2_against_dashd",
        "sets TransportPreference::V2Only through a sole Relay peer (rdashd -spv has no V2Only switch) and asserts PeerTracker.connected == 1",
    ),
    (
        "tests_slow_peer::a_slow_peer_is_kept_through_its_first_round_trip",
        "Spawn always connects ctx.dashd.addr instead of a sole Relay peer and the plan has no PeerTracker row",
    ),
    (
        "tests_transaction::test_rescan_re_emits_a_record_grown_past_its_first_window",
        "needs WalletManager::take_persistence_receiver (BlockProcessed.updated); no RPC equivalent",
    ),
    (
        "tests_transaction::test_spend_change_balance",
        "signs with the client wallet (build_and_sign)",
    ),
    (
        "tests_transaction::test_concurrent_builds_do_not_double_spend",
        "signs with the client wallet (build_and_sign)",
    ),
    (
        "tests_transaction::test_spend_incoming_balance",
        "signs with the client wallet (build_and_sign)",
    ),
    (
        "tests_transaction::test_drain_account_into_another",
        "signs with the client wallet and needs a BIP32 account",
    ),
    (
        "tests_mempool::test_broadcast_transaction_network_acceptance",
        "needs broadcast_transaction_and_wait's BroadcastResult; sendrawtransaction returns only a txid",
    ),
    (
        "tests_mempool::test_mempool_during_sync_detects_a_payment_before_sync_completes",
        "needs ClientConfig::mempool_during_sync; rdashd has no option for it",
    ),
    (
        "tests_multi_wallet::test_wallet_added_at_runtime_catches_up",
        "needs client.wallet() write access to add wallets at runtime",
    ),
    (
        "tests_multi_wallet::test_runtime_add_shared_block_two_wallets",
        "needs client.wallet() write access to add wallets at runtime",
    ),
    (
        "tests_multi_wallet::test_runtime_add_during_initial_sync",
        "needs client.wallet() write access to add wallets at runtime",
    ),
    (
        "tests_multi_wallet::test_runtime_add_with_tip_advance_during_rescan",
        "needs client.wallet() write access to add wallets at runtime",
    ),
    (
        "tests_multi_wallet::test_ensure_wallet_already_loaded_and_missing",
        "tests the dashd fixture; no SPV client",
    ),
    (
        "tests_multi_wallet::test_wallet_added_below_synced_wallet",
        "needs two wallets in one manager and DiskStorageManager checkpoint seeding",
    ),
    (
        "tests_multi_wallet::test_rescan_below_birth_of_a_wallet_born_at_the_anchor",
        "needs DiskStorageManager checkpoint seeding and wallet write access to rewind the scan; no RPC equivalent",
    ),
    (
        "tests_multi_wallet::test_legacy_seeded_store_resets_to_the_start_height_anchor",
        "needs ClientConfig::start_from_height, client.legacy_opens() and DiskStorageManager; no RPC equivalent",
    ),
    (
        "tests_multi_wallet::test_wallet_born_below_the_anchor_gets_its_history",
        "rdashd refuses a wallet born below the store start by design and test reads DiskStorageManager",
    ),
    (
        "tests_node_start::start_moves_to_fresh_ports_when_its_p2p_port_is_taken",
        "tests the dashd fixture; no SPV client",
    ),
    (
        "tests_node_start::start_moves_to_fresh_ports_when_its_rpc_port_is_taken",
        "tests the dashd fixture; no SPV client",
    ),
    (
        "tests_node_start::start_fails_at_once_when_dashd_exits_for_another_reason",
        "tests the dashd fixture; no SPV client",
    ),
];

/// Returns `true` (and prints the reason) when `SPV_IMPL=rdashd` is active for an out test.
pub(super) fn check_out_under_rdashd() -> bool {
    if !SpvImpl::from_env().is_rdashd() {
        return false;
    }
    let thread = std::thread::current();
    let full = thread.name().expect("test thread has a name");
    let mut parts = full.split("::");
    let key = match (parts.next(), parts.next()) {
        (Some(module), Some(func)) => format!("{module}::{func}"),
        _ => full.to_owned(),
    };
    let reason = RDASHD_OUT
        .iter()
        .find(|(name, _)| *name == key)
        .unwrap_or_else(|| panic!("out_under_rdashd! called from unlisted test {key}"))
        .1;
    println!("[rdashd-out] {full}: {reason}");
    true
}

macro_rules! out_under_rdashd {
    () => {
        if crate::sut::check_out_under_rdashd() {
            return;
        }
    };
}

/// Tracks peers observed connected and then disconnected (never counting unseen addresses as gone).
#[derive(Default)]
pub(super) struct PeerHistory {
    connected_ever: HashSet<SocketAddr>,
    disconnected_after: HashSet<SocketAddr>,
}

impl PeerHistory {
    pub(super) fn on_connected(&mut self, addr: SocketAddr) {
        self.connected_ever.insert(addr);
        self.disconnected_after.remove(&addr);
    }

    pub(super) fn on_disconnected(&mut self, addr: SocketAddr) {
        if self.connected_ever.contains(&addr) {
            self.disconnected_after.insert(addr);
        }
    }

    fn observe_event(&mut self, event: &NetworkEvent) {
        match event {
            NetworkEvent::PeerConnected(addr) => self.on_connected(*addr),
            NetworkEvent::PeerDisconnected(addr) => self.on_disconnected(*addr),
            _ => {}
        }
    }

    pub(super) fn all_disconnected(&self, wanted: &[SocketAddr]) -> bool {
        !wanted.is_empty()
            && wanted
                .iter()
                .all(|a| self.connected_ever.contains(a) && self.disconnected_after.contains(a))
    }
}

/// What the ported tests read of `SyncProgress`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Progress {
    pub(super) headers: u32,
    pub(super) filter_headers: u32,
    pub(super) filters_committed: u32,
    pub(super) synced: bool,
    pub(super) mempool_synced: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct WalletBalance {
    pub(super) spendable: u64,
    pub(super) immature: u64,
}

/// Client state captured at `stop`: read after stop (in-process) or right before `stop` RPC (rdashd).
#[derive(Clone, Debug)]
pub(super) struct Stopped {
    pub(super) progress: Progress,
    pub(super) txids: HashSet<Txid>,
    pub(super) transaction_count: usize,
    pub(super) spendable: u64,
}

#[derive(Clone, Debug)]
pub(super) enum PeerWait {
    Connected,
    Disconnected(Option<SocketAddr>),
    AllDisconnected(Vec<SocketAddr>),
}

pub(super) enum WalletSrc<'a> {
    Ctx,
    Mnemonic(&'a str),
}

pub(super) enum StorageSrc {
    Ctx,
    Fresh,
}

pub(super) struct Spawn<'a> {
    pub(super) wallet: WalletSrc<'a>,
    pub(super) storage: StorageSrc,
    pub(super) extra_peers: Vec<SocketAddr>,
    pub(super) mempool: MempoolStrategy,
}

impl<'a> Spawn<'a> {
    pub(super) fn ctx() -> Self {
        Self {
            wallet: WalletSrc::Ctx,
            storage: StorageSrc::Ctx,
            extra_peers: Vec::new(),
            mempool: MempoolStrategy::FetchAll,
        }
    }

    pub(super) fn mnemonic(mnemonic: &'a str) -> Self {
        Self {
            wallet: WalletSrc::Mnemonic(mnemonic),
            ..Self::ctx()
        }
    }

    pub(super) fn mempool(strategy: MempoolStrategy) -> Self {
        Self {
            storage: StorageSrc::Fresh,
            mempool: strategy,
            ..Self::ctx()
        }
    }
}

#[async_trait]
pub(super) trait SpvUnderTest: Send {
    async fn stop(self: Box<Self>) -> Stopped;
    async fn stop_checked(self: Box<Self>) -> Stopped {
        self.stop().await
    }
    async fn shutdown(self: Box<Self>) {
        let _ = self.stop().await;
    }
    async fn wait_progress(
        &mut self,
        pred: &(dyn for<'p> Fn(&'p Progress) -> bool + Send + Sync),
        timeout: Duration,
    ) -> Result<Progress, Progress>;
    async fn wait_synced(&mut self, target: u32) {
        let ok = |p: &Progress| p.synced && p.headers >= target && p.filters_committed >= target;
        if let Err(last) = self.wait_progress(&ok, SYNC_TIMEOUT).await {
            panic!("Timeout waiting for sync to height {target}: {last:?}");
        }
    }
    /// The header tip in the process, the processed tip against rdashd, so wait for the sync first.
    async fn best_block_hash(&self) -> BlockHash;
    async fn balance(&self) -> WalletBalance;
    async fn transaction_count(&self) -> usize;
    async fn has_transaction(&self, txid: &Txid) -> bool;
    async fn receive_address(&self) -> Address;
    async fn wait_mempool_tx(&mut self, timeout: Duration) -> Option<Txid>;
    async fn wait_wallet_synced(&mut self, target: u32);
    async fn wait_peer(&mut self, what: PeerWait, timeout: Duration) -> bool;
    fn skip_peer_events(&mut self);
    async fn broadcast(&self, tx: &Transaction) -> Result<Txid, String>;
}

fn progress_of(p: &SyncProgress) -> Progress {
    Progress {
        headers: p.headers().ok().map(|h| h.current_height()).unwrap_or(0),
        filter_headers: p.filter_headers().ok().map(|f| f.current_height()).unwrap_or(0),
        filters_committed: p.filters().ok().map(|f| f.committed_height()).unwrap_or(0),
        synced: p.is_synced(),
        mempool_synced: p.mempool().ok().is_some_and(|m| m.state() == SyncState::Synced),
    }
}

struct InProcess {
    handle: ClientHandle,
    wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallet_id: WalletId,
    receive_wallet: (Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId),
    peers: PeerHistory,
    _storage: Option<TempDir>,
}

impl InProcess {
    async fn read_stopped(&self) -> Stopped {
        let progress = progress_of(&self.handle.client.progress().await);
        let reader = self.wallet.read().await;
        let info = reader.get_wallet_info(&self.wallet_id).expect("Wallet info not found");
        let mut txids = HashSet::new();
        let mut transaction_count = 0usize;
        for account in info.accounts().all_accounts() {
            txids.extend(account.transactions().keys().copied());
            transaction_count += account.transactions().len();
        }
        for tx in info.immature_transactions() {
            txids.insert(tx.txid());
        }
        let spendable = reader
            .get_wallet_balance(&self.wallet_id)
            .expect("Failed to get wallet balance")
            .spendable();
        Stopped {
            progress,
            txids,
            transaction_count,
            spendable,
        }
    }
}

#[async_trait]
impl SpvUnderTest for InProcess {
    async fn stop(mut self: Box<Self>) -> Stopped {
        self.handle.stop().await;
        let stopped = self.read_stopped().await;
        self.handle.shutdown().await;
        stopped
    }

    async fn stop_checked(mut self: Box<Self>) -> Stopped {
        self.handle.stop_checked().await;
        let stopped = self.read_stopped().await;
        self.handle.shutdown().await;
        stopped
    }

    async fn shutdown(self: Box<Self>) {
        self.handle.shutdown().await;
    }

    async fn wait_progress(
        &mut self,
        pred: &(dyn for<'p> Fn(&'p Progress) -> bool + Send + Sync),
        timeout: Duration,
    ) -> Result<Progress, Progress> {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            let snap = progress_of(&self.handle.progress_receiver.borrow_and_update());
            if pred(&snap) {
                return Ok(snap);
            }
            tokio::select! {
                _ = &mut deadline => {
                    return Err(progress_of(&self.handle.progress_receiver.borrow()));
                }
                changed = self.handle.progress_receiver.changed() => {
                    if changed.is_err() {
                        panic!("Progress channel closed");
                    }
                }
            }
        }
    }

    async fn best_block_hash(&self) -> BlockHash {
        *self.handle.client.tip_header().await.expect("tip").hash()
    }

    async fn balance(&self) -> WalletBalance {
        let reader = self.wallet.read().await;
        let bal = reader.get_wallet_balance(&self.wallet_id).expect("Failed to get wallet balance");
        WalletBalance {
            spendable: bal.spendable(),
            immature: bal.immature(),
        }
    }

    async fn transaction_count(&self) -> usize {
        let reader = self.wallet.read().await;
        let info = reader.get_wallet_info(&self.wallet_id).expect("Wallet info not found");
        info.accounts().all_accounts().iter().map(|a| a.transactions().len()).sum()
    }

    async fn has_transaction(&self, txid: &Txid) -> bool {
        client_has_transaction(&self.handle.client, &self.wallet_id, txid).await
    }

    async fn receive_address(&self) -> Address {
        next_unused_receive_address(&self.receive_wallet.0, &self.receive_wallet.1).await
    }

    async fn wait_mempool_tx(&mut self, timeout: Duration) -> Option<Txid> {
        helpers::wait_for_mempool_tx(&mut self.handle.wallet_event_receiver, timeout).await
    }

    async fn wait_wallet_synced(&mut self, target: u32) {
        helpers::wait_for_wallet_synced(&self.wallet, &self.wallet_id, target).await;
    }

    async fn wait_peer(&mut self, what: PeerWait, timeout: Duration) -> bool {
        match what {
            PeerWait::Connected => {
                helpers::wait_for_network_event(
                    &mut self.handle.network_event_receiver,
                    |e| {
                        self.peers.observe_event(e);
                        matches!(e, NetworkEvent::PeerConnected(_))
                    },
                    timeout,
                )
                .await
            }
            PeerWait::Disconnected(target) => helpers::wait_for_network_event(
                &mut self.handle.network_event_receiver,
                |e| {
                    self.peers.observe_event(e);
                    matches!(
                        e,
                        NetworkEvent::PeerDisconnected(addr) if target.is_none_or(|t| t == *addr)
                    )
                },
                timeout,
            )
            .await,
            PeerWait::AllDisconnected(addrs) => {
                loop {
                    match self.handle.network_event_receiver.try_recv() {
                        Ok(event) => self.peers.observe_event(&event),
                        Err(broadcast::error::TryRecvError::Empty) => break,
                        Err(_) => return false,
                    }
                }
                if self.peers.all_disconnected(&addrs) {
                    return true;
                }
                helpers::wait_for_network_event(
                    &mut self.handle.network_event_receiver,
                    |e| {
                        self.peers.observe_event(e);
                        self.peers.all_disconnected(&addrs)
                    },
                    timeout,
                )
                .await
            }
        }
    }

    fn skip_peer_events(&mut self) {
        while let Ok(event) = self.handle.network_event_receiver.try_recv() {
            self.peers.observe_event(&event);
        }
    }

    async fn broadcast(&self, tx: &Transaction) -> Result<Txid, String> {
        self.handle
            .client
            .broadcast_transaction(tx)
            .await
            .map(|()| tx.txid())
            .map_err(|e| e.to_string())
    }
}

impl TestContext {
    pub(super) async fn spawn(&self, spawn: Spawn<'_>) -> Option<Box<dyn SpvUnderTest>> {
        match SpvImpl::from_env() {
            SpvImpl::InProcess => Some(self.spawn_in_process(spawn).await),
            SpvImpl::Rdashd(binary) => {
                if spawn.mempool == MempoolStrategy::BloomFilter {
                    return None;
                }
                let thread = std::thread::current();
                let full = thread.name().expect("test thread has a name");
                println!("[rdashd-in] {full}");
                let datadir = match spawn.storage {
                    StorageSrc::Ctx => Some(self.storage_dir.path().join("rdashd")),
                    StorageSrc::Fresh => None,
                };
                let mnemonic = match spawn.wallet {
                    WalletSrc::Ctx => self.dashd.wallet.mnemonic.as_str(),
                    WalletSrc::Mnemonic(m) => m,
                };
                let mut peers = vec![self.dashd.addr];
                peers.extend(spawn.extra_peers);
                let sut = RdashdSpv::spawn(&binary, datadir, mnemonic, &peers)
                    .await
                    .unwrap_or_else(|e| panic!("{e}"));
                Some(Box::new(sut))
            }
        }
    }

    async fn spawn_in_process(&self, spawn: Spawn<'_>) -> Box<dyn SpvUnderTest> {
        let (mut config, temp_storage) = match spawn.storage {
            StorageSrc::Ctx => (self.client_config.clone(), None),
            StorageSrc::Fresh => {
                let dir = TempDir::new().expect("Failed to create client temp dir");
                let cfg = create_test_config(dir.path().to_path_buf(), self.dashd.addr);
                (cfg, Some(dir))
            }
        };
        config.mempool_strategy = spawn.mempool;
        for peer in spawn.extra_peers {
            config.add_peer(peer);
        }

        let (wallet, wallet_id, receive_wallet) = match (spawn.wallet, &temp_storage) {
            (WalletSrc::Ctx, None) => (
                Arc::clone(&self.wallet),
                self.wallet_id,
                (Arc::clone(&self.wallet), self.wallet_id),
            ),
            (WalletSrc::Ctx, Some(_)) => {
                let (w, id) = create_test_wallet(&self.dashd.wallet.mnemonic, Network::Regtest);
                (w, id, (Arc::clone(&self.wallet), self.wallet_id))
            }
            (WalletSrc::Mnemonic(m), _) => {
                let (w, id) = create_test_wallet(m, Network::Regtest);
                assert_eq!(
                    helpers::get_spendable_balance(&w, &id).await,
                    0,
                    "Fresh wallet should start with zero balance"
                );
                (Arc::clone(&w), id, (w, id))
            }
        };

        let handle = create_and_start_client(&config, Arc::clone(&wallet)).await;
        Box::new(InProcess {
            handle,
            wallet,
            wallet_id,
            receive_wallet,
            peers: PeerHistory::default(),
            _storage: temp_storage,
        })
    }

    pub(super) fn assert_stopped_synced(&self, stopped: &Stopped, tip: u32) {
        assert_eq!(stopped.progress.headers, tip, "Header height mismatch");
        assert_eq!(stopped.progress.filter_headers, tip, "Filter header height mismatch");

        let spv_txids: HashSet<String> = stopped.txids.iter().map(ToString::to_string).collect();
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

        let expected_balance = self.dashd.wallet.utxo_balance();
        assert_eq!(stopped.spendable, expected_balance, "Wallet balance mismatch");
        tracing::info!(
            "Wallet validation passed: {} transactions, balance={}",
            spv_txids.len(),
            stopped.spendable
        );
    }
}

/// Spawns the FetchAll client and, on backends that support it, the BloomFilter peer.
pub(super) async fn spawn_both(
    ctx: &TestContext,
    extra_peers: Vec<SocketAddr>,
) -> (Box<dyn SpvUnderTest>, Option<Box<dyn SpvUnderTest>>) {
    let mut fa_spawn = Spawn::mempool(MempoolStrategy::FetchAll);
    fa_spawn.extra_peers = extra_peers.clone();
    let mut bf_spawn = Spawn::mempool(MempoolStrategy::BloomFilter);
    bf_spawn.extra_peers = extra_peers;
    let fa = ctx.spawn(fa_spawn).await.expect("FetchAll client");
    let bf = ctx.spawn(bf_spawn).await;
    (fa, bf)
}

fn pair<'a>(
    a: &'a mut dyn SpvUnderTest,
    b: Option<&'a mut (dyn SpvUnderTest + 'static)>,
) -> Vec<&'a mut dyn SpvUnderTest> {
    let mut clients = vec![a];
    if let Some(b) = b {
        clients.push(b);
    }
    clients
}

pub(super) async fn wait_synced_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
    target: u32,
) {
    join_all(pair(a, b).into_iter().map(|c| c.wait_synced(target))).await;
}

pub(super) async fn wait_mempool_synced_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
) {
    let pred = |p: &Progress| p.mempool_synced;
    let timeout = Duration::from_secs(30);
    for (i, res) in join_all(pair(a, b).into_iter().map(|c| c.wait_progress(&pred, timeout)))
        .await
        .into_iter()
        .enumerate()
    {
        assert!(res.is_ok(), "Client {i}: expected mempool to reach Synced state: {res:?}");
    }
}

pub(super) async fn wait_mempool_tx_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
    timeout: Duration,
) -> Option<Txid> {
    let mut res = join_all(pair(a, b).into_iter().map(|c| c.wait_mempool_tx(timeout))).await;
    if res.len() == 2 {
        match (res[0], res[1]) {
            (Some(ta), Some(tb)) => assert_eq!(ta, tb, "Clients detected different txids"),
            (None, None) => {}
            (ta, tb) => panic!("Strategy mismatch: client_a={ta:?}, client_b={tb:?}"),
        }
    }
    res.remove(0)
}

pub(super) async fn wait_mempool_txs_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
    count: usize,
    timeout: Duration,
) -> HashSet<Txid> {
    async fn collect_n(
        client: &mut dyn SpvUnderTest,
        count: usize,
        timeout: Duration,
    ) -> HashSet<Txid> {
        let mut txids = HashSet::new();
        for _ in 0..count {
            let txid =
                client.wait_mempool_tx(timeout).await.expect("Expected TransactionDetected event");
            txids.insert(txid);
        }
        txids
    }

    let mut res = join_all(pair(a, b).into_iter().map(|c| collect_n(c, count, timeout))).await;
    if res.len() == 2 {
        assert_eq!(res[0], res[1], "Clients detected different txid sets");
    }
    res.remove(0)
}

pub(super) async fn assert_no_mempool_tx_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
    wait: Duration,
) {
    if let Some(txid) = wait_mempool_tx_both(a, b, wait).await {
        panic!("Unexpected TransactionDetected event with txid: {txid}");
    }
}

pub(super) async fn wait_peer_both(
    a: &mut dyn SpvUnderTest,
    b: Option<&mut (dyn SpvUnderTest + 'static)>,
    what: PeerWait,
    timeout: Duration,
) -> bool {
    join_all(pair(a, b).into_iter().map(|c| c.wait_peer(what.clone(), timeout)))
        .await
        .into_iter()
        .all(|ok| ok)
}

pub(super) async fn shutdown_both(a: Box<dyn SpvUnderTest>, b: Option<Box<dyn SpvUnderTest>>) {
    for client in std::iter::once(a).chain(b) {
        client.shutdown().await;
    }
}

#[test]
fn every_dashd_sync_test_is_classified() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dashd_sync");
    let mut seen = BTreeSet::new();
    for &(entry, reason) in RDASHD_OUT {
        assert!(seen.insert(entry), "duplicate RDASHD_OUT entry: {entry}");
        assert!(!reason.trim().is_empty(), "empty RDASHD_OUT reason for: {entry}");
        let (module, func) = entry
            .split_once("::")
            .unwrap_or_else(|| panic!("RDASHD_OUT entry missing module::func: {entry}"));
        let path = dir.join(format!("{module}.rs"));
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("RDASHD_OUT entry {entry}: read {}: {e}", path.display()));
        assert!(
            src.contains(&format!("fn {func}(")),
            "RDASHD_OUT entry does not exist in {}: {entry}",
            path.display()
        );
    }
    println!("rdashd -spv suite: {} out", RDASHD_OUT.len());
}

#[test]
fn spv_impl_env_parsing() {
    assert_eq!(parse_spv_impl(None, None, None), Ok(SpvImpl::InProcess));
    assert_eq!(parse_spv_impl(Some("dash-spv"), None, None), Ok(SpvImpl::InProcess));
    assert_eq!(
        parse_spv_impl(Some("rdashd"), Some("/bin/rdashd"), None),
        Ok(SpvImpl::Rdashd(PathBuf::from("/bin/rdashd")))
    );
    assert_eq!(
        parse_spv_impl(Some("rdashd"), Some("/bin/rdashd"), Some("")),
        Ok(SpvImpl::Rdashd(PathBuf::from("/bin/rdashd")))
    );
    assert!(parse_spv_impl(Some("rdashd"), None, None).unwrap_err().contains("RDASHD_PATH"));
    assert!(parse_spv_impl(Some("rdashd"), Some(""), None).unwrap_err().contains("RDASHD_PATH"));
    assert!(parse_spv_impl(Some("rdashd"), Some("/bin/rdashd"), Some("rdashd"))
        .unwrap_err()
        .contains("DASHD_FRONT"));
    assert!(parse_spv_impl(Some("other"), None, None).unwrap_err().contains("SPV_IMPL"));
    assert!(parse_spv_impl(Some(""), None, None).unwrap_err().contains("SPV_IMPL"));
}

#[test]
fn peer_history_requires_connect_before_disconnect() {
    let a: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:10002".parse().unwrap();
    let mut h = PeerHistory::default();

    assert!(!h.all_disconnected(&[a]));
    h.on_disconnected(a);
    assert!(!h.all_disconnected(&[a]), "disconnect without prior connect must not satisfy wait");

    h.on_connected(a);
    assert!(!h.all_disconnected(&[a]));
    h.on_disconnected(a);
    assert!(h.all_disconnected(&[a]));
    assert!(!h.all_disconnected(&[a, b]), "unseen peer b must keep AllDisconnected false");

    h.on_connected(b);
    h.on_connected(a);
    assert!(!h.all_disconnected(&[a, b]), "reconnected peer a must disconnect again");
    h.on_disconnected(b);
    assert!(!h.all_disconnected(&[a, b]));
    h.on_disconnected(a);
    assert!(h.all_disconnected(&[a, b]));
}
