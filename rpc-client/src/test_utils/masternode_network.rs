//! Masternode network test infrastructure.
//!
//! Manages a pre-generated masternode network (1 controller + N masternodes)
//! for integration testing of masternode list sync against real dashd peers.

use std::env;
use std::fmt::Write;
use std::fs;
use std::iter;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::RpcApi;
use dashcore::BlockHash;
use dashcore::sml::llmq_type::LLMQType;
use serde::Deserialize;
use serde_json::Value;
use tempfile::TempDir;
use tokio::time;
use tracing::{debug, info, warn};

use super::front;
use super::fs_helpers::RetainedTempDir;
use super::imported;
use super::node::{DEFAULT_START_TIMEOUT, find_available_port};
use super::{DashCoreConfig, DashCoreNode, NodeImpl, WalletFile};

// With SPORK_21 off, each regtest quorum member connects to two peers.
const EXPECTED_QUORUM_CONNECTIONS: usize = 2;
const WAIT_FOR_ISLOCK_SECONDS: u64 = 600;
/// The sporks the generated network has on, but for SPORK_3, which v24 no longer has, and SPORK_21,
/// which the setup switches off.
const GENERATED_SPORKS: [&str; 3] =
    ["SPORK_2_INSTANTSEND_ENABLED", "SPORK_17_QUORUM_DKG_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED"];

/// Metadata for a pre-generated masternode network, deserialized from network.json.
#[derive(Debug, Deserialize)]
pub struct NetworkMetadata {
    pub version: String,
    pub chain_height: u32,
    pub dkg_cycles_completed: u32,
    pub dkg_interval: u32,
    pub controller: ControllerInfo,
    pub masternodes: Vec<MasternodeInfo>,
    pub spork_private_key: String,
    pub dashd_extra_args: Vec<String>,
}

/// Controller node info from network.json.
#[derive(Debug, Deserialize)]
pub struct ControllerInfo {
    pub datadir: String,
    pub wallet: String,
}

/// Individual masternode info from network.json.
#[derive(Debug, Deserialize)]
pub struct MasternodeInfo {
    pub index: u32,
    pub datadir: String,
    pub pro_tx_hash: String,
    pub bls_private_key: String,
    pub bls_public_key: String,
    pub owner_address: String,
    pub voting_address: String,
    pub payout_address: String,
}

impl NetworkMetadata {
    fn from_json(path: &Path) -> Self {
        let contents = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {}", path.display(), e));
        serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("Failed to parse {}: {}", path.display(), e))
    }
}

/// What a masternode network runs when it isn't `DASHD_PATH`'s dashd in every place
/// ([`MasternodeTestContext::with_setup`]).
#[derive(Debug, Clone, Default)]
pub struct MasternodeSetup {
    /// The dashd to run, `DASHD_PATH`'s if there is none.
    pub dashd: Option<PathBuf>,
    /// The masternodes (indexes in `metadata.masternodes`) that run the rdashd at `RDASHD_PATH`.
    /// They start empty and take the chain from the controller, so they have no share of a
    /// generated quorum's key.
    pub rdashd: Vec<usize>,
    /// Arguments for every node, after the network's own.
    pub extra_args: Vec<String>,
    /// Whether the controller has the transaction index and a finished masternode sync.
    // Core: v24.0.3 src/governance/object.cpp:798-804
    pub governance: bool,
}

/// Test context managing a full masternode network (controller + masternodes).
///
/// Starts dashd instances from pre-generated blockchain data, connects them,
/// and provides the controller's P2P address for SPV client testing.
pub struct MasternodeTestContext {
    pub controller: DashCoreNode,
    pub masternodes: Vec<DashCoreNode>,
    pub metadata: NetworkMetadata,
    /// The P2P address the client dials: the controller's, or with `DASHD_FRONT=rdashd` that of
    /// the rdashd in front of it.
    pub controller_addr: SocketAddr,
    pub wallet: WalletFile,
    pub expected_height: u32,
    /// The masternode [`Self::new_leaving_out`] did not start (its index in
    /// `metadata.masternodes`). Its registered service is still the generated
    /// one until [`Self::move_service`] moves it.
    pub left_out: Option<usize>,
    /// No masternode holds a share of the quorums that sign now ([`Self::replace_imported_quorums`]).
    imported_quorums: bool,
    /// Current mock time used for DKG phase orchestration.
    mocktime: u64,
    /// The nodes' datadirs, retained and removed after the nodes above have stopped.
    datadirs: Vec<RetainedTempDir>,
}

impl MasternodeTestContext {
    /// Create a new masternode test context.
    ///
    /// When `controller_only` is true, only the controller node is started
    /// (sufficient for static masternode list sync tests).
    ///
    /// Returns `None` when `SKIP_DASHD_TESTS=1` or when the dashd binary lacks
    /// the RPC miner (`generatetoaddress`) — every masternode test mines
    /// blocks, so without the miner none can run. Missing or invalid
    /// `DASHD_PATH` / `DASHD_MN_DATADIR` env vars panic, matching the
    /// `DashdTestContext::new` policy in `tests/dashd_sync`: a CI
    /// misconfiguration must fail loudly rather than silently skipping
    /// every dashd-backed test.
    pub async fn new(controller_only: bool) -> Option<Self> {
        Self::start(controller_only, None, MasternodeSetup::default()).await
    }

    /// Starts the full network with [`MasternodeSetup::governance`].
    pub async fn new_for_governance() -> Option<Self> {
        let setup = MasternodeSetup {
            governance: true,
            ..Default::default()
        };
        Self::start(false, None, setup).await
    }

    /// Starts the full network as `setup` says.
    pub async fn with_setup(setup: MasternodeSetup) -> Option<Self> {
        Self::start(false, None, setup).await
    }

    /// Like `new(false)`, except that masternode `index` (of
    /// `metadata.masternodes`) does not start ([`Self::left_out`]), for another
    /// node to run with its operator key: once that node listens, it moves the
    /// masternode's service to its port with [`Self::move_service`].
    /// `mine_dkg_cycle` expects every masternode to run, so it is not for this
    /// network.
    pub async fn new_leaving_out(index: usize) -> Option<Self> {
        Self::start(false, Some(index), MasternodeSetup::default()).await
    }

    async fn start(
        controller_only: bool,
        left_out: Option<usize>,
        setup: MasternodeSetup,
    ) -> Option<Self> {
        if env::var("SKIP_DASHD_TESTS").is_ok() {
            eprintln!("Skipping dashd integration test (SKIP_DASHD_TESTS is set)");
            return None;
        }

        let binary = |of: NodeImpl| of.binary().unwrap_or_else(|missing| panic!("{missing}"));
        let node_impl = match setup.dashd {
            Some(_) => NodeImpl::Dashd,
            None => NodeImpl::from_env(),
        };
        let dashd_path = setup.dashd.clone().unwrap_or_else(|| binary(node_impl));
        assert!(dashd_path.exists(), "the node binary does not exist: {}", dashd_path.display());

        let mn_datadir = env::var("DASHD_MN_DATADIR")
            .ok()
            .map(PathBuf::from)
            .expect("DASHD_MN_DATADIR must be set for masternode tests");
        assert!(mn_datadir.exists(), "DASHD_MN_DATADIR does not exist: {}", mn_datadir.display());

        let metadata = NetworkMetadata::from_json(&mn_datadir.join("network.json"));
        info!(
            "Loaded masternode network: height={}, dkg_cycles={}, masternodes={}",
            metadata.chain_height,
            metadata.dkg_cycles_completed,
            metadata.masternodes.len()
        );

        let wallet = WalletFile::from_json(&mn_datadir, &metadata.controller.wallet);
        info!(
            "Loaded wallet: {} transactions, balance: {:.8}",
            wallet.transaction_count, wallet.balance
        );

        let mut shared_args: Vec<String> = metadata.dashd_extra_args.clone();
        shared_args.push(format!("-sporkkey={}", metadata.spork_private_key));
        shared_args.push("-debug=all".to_string());
        shared_args.push("-debuglogfile=debug.log".to_string());
        shared_args.extend(setup.extra_args.iter().cloned());

        let controller_temp = TempDir::new().expect("failed to create controller temp dir");
        // Declared before the nodes, so a node stops before its datadir is retained and removed,
        // also after a panic during setup.
        let mut datadirs = Vec::new();
        let copy_fixture = |impl_, name: &str, datadir: &Path| {
            let template = format!("regtest-mn-{name}");
            let src = mn_datadir.join(name);
            imported::copy_fixture(impl_, &src, datadir, &template, &metadata.dashd_extra_args);
        };
        copy_fixture(node_impl, &metadata.controller.datadir, controller_temp.path());
        let mut controller_config = DashCoreConfig {
            dashd_path: dashd_path.clone(),
            datadir: controller_temp.path().to_path_buf(),
            wallet: metadata.controller.wallet.clone(),
            p2p_port: find_available_port(),
            rpc_port: find_available_port(),
            extra_args: shared_args.clone(),
            start_timeout: DEFAULT_START_TIMEOUT,
            node_impl,
        };
        if setup.governance {
            controller_config.extra_args.push("-txindex=1".to_string());
        }
        if !controller_only {
            // The wallet resubmits pending transactions before the first RPC can set their age.
            controller_config.extra_args.push(format!("-mocktime={}", setup_transaction_time()));
        }
        let mut controller = DashCoreNode::with_config(controller_config);
        let controller_addr = controller.start().await;
        datadirs.push(RetainedTempDir::new(controller_temp, "controller".to_string()));

        // Every masternode test path mines blocks (DKG cycles, ISLOCK, mocktime
        // bumps), so a dashd binary without the RPC miner cannot run any of
        // them. Some Windows release builds ship without `generatetoaddress`
        // compiled in. Detect this and skip rather than panicking deep inside
        // a test, mirroring the policy in `DashdTestContext`.
        if !controller.supports_mining() {
            eprintln!("Skipping masternode test (dashd RPC miner not available)");
            return None;
        }

        info!("Controller started at {}", controller_addr);

        let mut masternodes = Vec::new();
        if let Some(index) = left_out {
            assert!(index < metadata.masternodes.len(), "no masternode {index} to leave out");
        }
        let mut services = Vec::new();
        if !controller_only {
            for (idx, mn_info) in metadata.masternodes.iter().enumerate() {
                if left_out == Some(idx) {
                    continue;
                }
                let rust = setup.rdashd.contains(&idx);
                let idx = masternodes.len();
                let mn_temp = TempDir::new().expect("failed to create mn temp dir");
                if !rust {
                    copy_fixture(node_impl, &mn_info.datadir, mn_temp.path());
                }
                let (mn_path, mn_impl) = if rust {
                    (binary(NodeImpl::Rdashd), NodeImpl::Rdashd)
                } else {
                    (dashd_path.clone(), node_impl)
                };

                let mut mn_args = shared_args.clone();
                mn_args.push("-txindex=1".to_string());
                mn_args.push(format!("-masternodeblsprivkey={}", mn_info.bls_private_key));
                if !rust && node_impl == NodeImpl::Rdashd {
                    // The import brings no quorum shares, so no node could answer a recovery,
                    // and each request closes its connection in the middle of a DKG.
                    mn_args.push("-llmq-data-recovery=0".to_string());
                }

                let rpc_port = find_available_port();
                let mn_config = DashCoreConfig {
                    dashd_path: mn_path,
                    datadir: mn_temp.path().to_path_buf(),
                    wallet: "".to_string(),
                    p2p_port: find_available_port(),
                    rpc_port,
                    extra_args: mn_args,
                    start_timeout: DEFAULT_START_TIMEOUT,
                    node_impl: mn_impl,
                };
                let mut node = DashCoreNode::with_config(mn_config);
                let addr = node.start().await;
                // A peer that connects before its service update cannot send MNAUTH on that connection.
                set_mn_thread_active(&node, false);
                info!("Masternode {} started at {}", mn_info.datadir, addr);

                let label = format!("masternode-{idx}-{rpc_port}");
                datadirs.push(RetainedTempDir::new(mn_temp, label));
                services.push((mn_info, node.p2p_port()));
                masternodes.push(node);
            }

            // Backdated handshakes could hit the peer idle timeout when signing starts.
            controller.set_mocktime(0);
            connect_all_nodes(&controller, &masternodes).await;
        }

        let rdashd: Vec<&DashCoreNode> = setup.rdashd.iter().map(|i| &masternodes[*i]).collect();
        wait_for_chain(&controller, &rdashd).await;

        // Only synced masternodes record when they first see transactions in a block.
        for node in iter::once(&controller).chain(&masternodes) {
            force_finish_mnsync(node);
        }
        switch_on_generated_sporks(&controller, &masternodes);
        if !controller_only {
            // Update each masternode's service address to match its actual P2P port.
            // The proTx entries from generation reference the original ports, but the
            // nodes now run on different ports. Without this update, quorum connections
            // between masternodes would fail (dashd connects to registered addresses).
            update_mn_service_addresses(&controller, &services, &metadata);

            // Disable `SPORK_21_QUORUM_ALL_CONNECTED` to match upstream Dash
            // Core functional tests (`p2p_instantsend.py`,
            // `feature_llmq_is_*.py`, `feature_llmq_rotation.py`) which all
            // run with SPORK_21 OFF. The pre-generated chain bakes this spork
            // at value=0 (ON), which switches `GetQuorumConnections` into the
            // asymmetric `DeterministicOutboundConnection` hub-and-spoke mode.
            // With only 4 MNs and our fixed pre-generated proTxHashes, that
            // produces a degenerate topology where one MN ends up as the
            // outbound initiator against all three others, so none of them
            // ever put it in their `masternodeQuorumRelayMembers` set, no
            // `QSENDRECSIGS` reaches it, and its recovered input-lock sig
            // never propagates back — leaving ISLOCK sessions stuck at a
            // single share. Setting the spork to `4070908800` (far-future
            // timestamp) disables it per Dash Core convention.
            if controller
                .try_rpc_call(
                    "sporkupdate",
                    &["SPORK_21_QUORUM_ALL_CONNECTED".into(), 4070908800i64.into()],
                )
                .is_none()
            {
                warn!("Failed to disable SPORK_21_QUORUM_ALL_CONNECTED");
            }
            // Mine one block so the updated spork value is gossiped to MNs
            // before any signing session starts.
            {
                let addr = controller.get_new_address();
                controller.generate_blocks(1, &addr);
            }
            front::relay_sporks(&controller, &rdashd).await;
        }

        let expected_height = controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .expect("getblockcount on controller") as u32;

        let mut mocktime = {
            let hash = controller.get_best_block_hash().to_string();
            let block_info = controller
                .try_rpc_call("getblock", &[hash.into()])
                .expect("getblock on controller");
            block_info["time"].as_u64().expect("block time") + 1
        };
        if !controller_only {
            // A signer reading service updates from disk uses the block timestamp
            // as their first-seen time, even if its clock was behind when they arrived.
            mocktime += WAIT_FOR_ISLOCK_SECONDS;
        }

        let mut ctx = MasternodeTestContext {
            controller,
            masternodes,
            metadata,
            controller_addr,
            wallet,
            expected_height,
            left_out,
            imported_quorums: node_impl == NodeImpl::Rdashd,
            mocktime,
            datadirs,
        };
        ctx.wait_for_sync();
        if let Err(error) = wait_for_masternodes_ready(&ctx.controller, &ctx.masternodes) {
            panic!("{error}");
        }
        for mn in &ctx.masternodes {
            set_mn_thread_active(mn, true);
        }
        // A masternode left out is one connection less for the others.
        let connections = EXPECTED_QUORUM_CONNECTIONS - usize::from(left_out.is_some());
        for mn in &ctx.masternodes {
            wait_for_peers(mn, connections, |peer| peer["verified_proregtx_hash"].is_string())
                .await;
        }
        // Let the masternodes see the service updates before advancing their clocks.
        for node in iter::once(&ctx.controller).chain(&ctx.masternodes) {
            node.set_mocktime(mocktime);
        }
        // A connection silent for 20 minutes is dropped, and one to the controller comes back only
        // after a minute: each carries a message at the new time before a test moves it on.
        for node in iter::once(&ctx.controller).chain(&ctx.masternodes) {
            node.rpc_call("ping", &[]);
        }
        for node in iter::once(&ctx.controller).chain(&ctx.masternodes) {
            wait_for_live_peers(node, mocktime).await;
        }

        if front::wanted() {
            let mut args = ctx.metadata.dashd_extra_args.clone();
            args.push(format!("-mocktime={mocktime}"));
            ctx.controller_addr = ctx.controller.start_front(None, args).await;
            ctx.controller.relay_sporks_to_front().await;
            force_finish_mnsync(ctx.controller.front().expect("just started"));
            info!("The client's peer is the rdashd at {}", ctx.controller_addr);
        }

        info!("Network ready: controller at height {}, mocktime={}", expected_height, mocktime);

        Some(ctx)
    }

    /// Sends `protx update_service` moving masternode `index`'s registered
    /// service to `127.0.0.1:port`, for the node that runs it there; the next
    /// block confirms it.
    pub fn move_service(&self, index: usize, port: u16) {
        let mn_info = &self.metadata.masternodes[index];
        // The controller mines a transaction once it is locked or was first seen this long ago.
        self.controller.set_mocktime(self.mocktime - WAIT_FOR_ISLOCK_SECONDS - 1);
        update_service(&self.controller, &self.metadata, mn_info, port)
            .unwrap_or_else(|e| panic!("protx update_service {}: {e}", mn_info.datadir));
        self.controller.set_mocktime(self.mocktime);
    }

    /// The network's mock time, which [`Self::bump_mocktime`] advances.
    pub fn mocktime(&self) -> u64 {
        self.mocktime
    }

    pub fn bump_mocktime(&mut self, seconds: u64) {
        self.mocktime += seconds;
        let time = self.mocktime;
        let nodes = iter::once(&self.controller).chain(self.controller.front());
        for node in nodes.chain(&self.masternodes) {
            node.try_rpc_call("setmocktime", &[time.into()]);
            node.try_rpc_call("mockscheduler", &[seconds.into()]);
        }
    }

    /// Sets spork `name` to `value` on the controller and waits until every masternode has it.
    pub fn set_spork(&mut self, name: &str, value: i64) {
        // A node takes a spork only if it was signed later than the one it has.
        self.bump_mocktime(1);
        self.controller.rpc_call("sporkupdate", &[name.into(), value.into()]);
        for mn in &self.masternodes {
            let start = Instant::now();
            while mn.try_rpc_call("spork", &["show".into()]).is_none_or(|s| s[name] != value) {
                assert!(start.elapsed() < Duration::from_secs(60), "a masternode misses {name}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Generate blocks on the controller and wait for all nodes to sync.
    pub fn move_blocks(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        self.bump_mocktime(1);
        let addr = self.controller.get_new_address();
        self.controller.generate_blocks(count, &addr);
        self.wait_for_sync();
    }

    /// For each node its chain tips, its peers and the end of its `debug.log`.
    fn sync_states(&self) -> String {
        let nodes = iter::once(("controller".to_owned(), &self.controller)).chain(
            self.masternodes.iter().enumerate().map(|(i, mn)| (format!("masternode {i}"), mn)),
        );
        let mut text = String::new();
        for (name, node) in nodes {
            // One call's time limit for a node that no longer answers.
            let tips = node.try_rpc_call("getchaintips", &[]);
            let peers = tips.as_ref().and_then(|_| node.try_rpc_call("getpeerinfo", &[]));
            let (tips, peers) = (tips.unwrap_or_default(), peers.unwrap_or_default());
            let peers = peers.as_array().into_iter().flatten().map(|peer| {
                let fields = ["addr", "inbound", "synced_headers", "synced_blocks", "inflight"];
                fields.map(|f| format!("{f}={}", peer[f])).join(" ")
            });
            let peers = peers.collect::<Vec<_>>().join("\n  ");
            let (kind, log) = (node.node_impl(), node.debug_log_tail(200));
            write!(text, "\n{name} ({kind:?}): tips {tips}\n  {peers}\n{log}").expect("a String");
        }
        text
    }

    /// Wait for all masternode nodes to reach the same height as the controller.
    fn wait_for_sync(&self) {
        let target_height = self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .expect("getblockcount on controller");

        for mn in &self.masternodes {
            let start = Instant::now();
            loop {
                let h = mn.try_rpc_call("getblockcount", &[]).and_then(|v| v.as_u64()).unwrap_or(0);
                if h >= target_height {
                    break;
                }
                if start.elapsed() > Duration::from_secs(30) {
                    panic!(
                        "Masternode sync timeout, expected {target_height}{}",
                        self.sync_states()
                    );
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    /// Wait for masternodes to reach a specific DKG phase for the given quorum type and hash.
    ///
    /// Returns true if enough members reached the phase within the timeout.
    #[allow(clippy::too_many_arguments)]
    fn wait_for_quorum_phase(
        &mut self,
        llmq_type: &str,
        quorum_hash: &str,
        phase: u64,
        expected_members: usize,
        check_received_messages: Option<&str>,
        check_received_messages_count: u64,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let mut poll_iter: u32 = 0;

        while start.elapsed() < timeout {
            let mut member_count = 0;
            for mn in &self.masternodes {
                if let Some(status) = mn.try_rpc_call("quorum", &["dkgstatus".into()])
                    && let Some(sessions) = status.get("session").and_then(|s| s.as_array())
                {
                    for session in sessions {
                        let session_type = session.get("llmqType").and_then(|t| t.as_str());
                        if session_type != Some(llmq_type) {
                            continue;
                        }
                        let qs = session.get("status").unwrap_or(session);
                        let hash_matches =
                            qs.get("quorumHash").and_then(|h| h.as_str()) == Some(quorum_hash);
                        let phase_matches = qs.get("phase").and_then(|p| p.as_u64()) == Some(phase);
                        let messages_match = check_received_messages.is_none_or(|field| {
                            qs.get(field).and_then(|v| v.as_u64()).unwrap_or(0)
                                >= check_received_messages_count
                        });
                        if hash_matches && phase_matches && messages_match {
                            member_count += 1;
                            break;
                        }
                    }
                }
            }
            if member_count >= expected_members {
                return true;
            }
            if poll_iter.is_multiple_of(5) {
                self.bump_mocktime(1);
            }
            poll_iter += 1;
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// Wait until the controller would mine a non-null commitment of `llmq_type`
    /// for `quorum_hash` in its next block (`quorum dkgstatus`
    /// `minableCommitments`; a null commitment has no signers).
    fn wait_for_minable_commitment(
        &mut self,
        llmq_type: LLMQType,
        quorum_hash: &str,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let llmq_type = u64::from(u8::from(llmq_type));
        let mut poll_iter: u32 = 0;

        while start.elapsed() < timeout {
            let status = self.controller.try_rpc_call("quorum", &["dkgstatus".into()]);
            let minable = status
                .as_ref()
                .and_then(|status| status.get("minableCommitments"))
                .and_then(|commitments| commitments.as_array())
                .is_some_and(|commitments| {
                    commitments.iter().any(|commitment| {
                        commitment.get("llmqType").and_then(|t| t.as_u64()) == Some(llmq_type)
                            && commitment.get("quorumHash").and_then(|h| h.as_str())
                                == Some(quorum_hash)
                            && commitment.get("signersCount").and_then(|c| c.as_u64()).unwrap_or(0)
                                > 0
                    })
                });
            if minable {
                return true;
            }
            if poll_iter.is_multiple_of(5) {
                self.bump_mocktime(1);
            }
            poll_iter += 1;
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// Wait for quorum connections between masternodes to be actually established.
    ///
    /// Checks the `quorumConnections` field in dkgstatus for masternodes that have
    /// outbound connections marked as `connected: true`. The TCP connections use
    /// real wall-clock time, so mockscheduler alone is not enough.
    fn wait_for_quorum_connections(
        &mut self,
        llmq_type: &str,
        quorum_hash: &str,
        expected_connections: usize,
        expected_members: usize,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let mut poll_iter: u32 = 0;

        while start.elapsed() < timeout {
            let mut connected_members = 0;

            for mn in &self.masternodes {
                let Some(status) = mn.try_rpc_call("quorum", &["dkgstatus".into()]) else {
                    continue;
                };
                let Some(sessions) = status.get("session").and_then(|s| s.as_array()) else {
                    continue;
                };
                let has_session = sessions.iter().any(|session| {
                    session.get("llmqType").and_then(|t| t.as_str()) == Some(llmq_type)
                        && session
                            .get("status")
                            .unwrap_or(session)
                            .get("quorumHash")
                            .and_then(|h| h.as_str())
                            == Some(quorum_hash)
                });
                if !has_session {
                    continue;
                }

                let Some(conn_groups) = status.get("quorumConnections").and_then(|c| c.as_array())
                else {
                    continue;
                };

                let Some(conn_group) = conn_groups.iter().find(|conn_group| {
                    conn_group.get("llmqType").and_then(|t| t.as_str()) == Some(llmq_type)
                        && conn_group.get("quorumHash").and_then(|h| h.as_str())
                            == Some(quorum_hash)
                }) else {
                    continue;
                };

                let connected = conn_group
                    .get("quorumConnections")
                    .and_then(|p| p.as_array())
                    .map(|peers| {
                        peers
                            .iter()
                            .filter(|p| p.get("connected").and_then(|c| c.as_bool()) == Some(true))
                            .count()
                    })
                    .unwrap_or(0);
                if connected >= expected_connections {
                    connected_members += 1;
                }
            }

            if connected_members >= expected_members {
                debug!(
                    "Quorum connections established for {} ({} members with {} peers each)",
                    llmq_type, connected_members, expected_connections
                );
                return true;
            }
            if poll_iter.is_multiple_of(5) {
                self.bump_mocktime(1);
            }
            poll_iter += 1;
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn wait_for_masternode_probes(
        &mut self,
        llmq_type: &str,
        quorum_hash: &str,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let mut poll_iter: u32 = 0;

        while start.elapsed() < timeout {
            let mut all_probed = true;

            'nodes: for mn in &self.masternodes {
                let Some(status) = mn.try_rpc_call("quorum", &["dkgstatus".into()]) else {
                    all_probed = false;
                    break;
                };
                let Some(conn_groups) = status.get("quorumConnections").and_then(|c| c.as_array())
                else {
                    all_probed = false;
                    break;
                };

                for conn_group in conn_groups {
                    let type_matches =
                        conn_group.get("llmqType").and_then(|t| t.as_str()) == Some(llmq_type);
                    let hash_matches =
                        conn_group.get("quorumHash").and_then(|h| h.as_str()) == Some(quorum_hash);
                    if !type_matches || !hash_matches {
                        continue;
                    }

                    let Some(peers) =
                        conn_group.get("quorumConnections").and_then(|p| p.as_array())
                    else {
                        all_probed = false;
                        break 'nodes;
                    };

                    for peer in peers {
                        if peer.get("outbound").and_then(|v| v.as_bool()) != Some(false) {
                            continue;
                        }
                        let Some(pro_tx_hash) = peer.get("proTxHash").and_then(|v| v.as_str())
                        else {
                            all_probed = false;
                            break 'nodes;
                        };
                        let Some(info) =
                            mn.try_rpc_call("protx", &["info".into(), pro_tx_hash.into()])
                        else {
                            all_probed = false;
                            break 'nodes;
                        };
                        let meta = info.get("metaInfo").unwrap_or(&info);
                        let last_success = meta
                            .get("lastOutboundSuccessElapsed")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(u64::MAX);
                        let last_attempt = meta
                            .get("lastOutboundAttemptElapsed")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(u64::MAX);
                        let is_expected_mn = self
                            .metadata
                            .masternodes
                            .iter()
                            .any(|mn_info| mn_info.pro_tx_hash == pro_tx_hash);
                        if is_expected_mn {
                            if last_success > 55 * 60 {
                                all_probed = false;
                                break 'nodes;
                            }
                        } else if last_attempt > 55 * 60 && last_success > 55 * 60 {
                            all_probed = false;
                            break 'nodes;
                        }
                    }
                }
            }

            if all_probed {
                return true;
            }
            if poll_iter.is_multiple_of(5) {
                self.bump_mocktime(1);
            }
            poll_iter += 1;
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn dkg_wait_diagnostic(
        &self,
        llmq_type: &str,
        quorum_hash: &str,
        timeout_secs: u64,
        received_field: Option<&str>,
    ) -> String {
        let load1 = fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|load| load.split_whitespace().next().map(str::to_owned))
            .unwrap_or_else(|| "unavailable".to_owned());
        let mut members = Vec::new();

        for (index, mn) in self.masternodes.iter().enumerate() {
            let mut state = "session=absent".to_owned();
            let mut connections = "connections=absent".to_owned();
            if let Some(status) = mn.try_rpc_call("quorum", &["dkgstatus".into()]) {
                if let Some(session) =
                    status.get("session").and_then(Value::as_array).and_then(|sessions| {
                        sessions.iter().find(|session| {
                            session.get("llmqType").and_then(Value::as_str) == Some(llmq_type)
                                && session
                                    .get("status")
                                    .unwrap_or(session)
                                    .get("quorumHash")
                                    .and_then(Value::as_str)
                                    == Some(quorum_hash)
                        })
                    })
                {
                    let status = session.get("status").unwrap_or(session);
                    let phase = status.get("phase").and_then(Value::as_u64);
                    let mut received = Vec::new();
                    for field in [
                        "receivedContributions",
                        "receivedComplaints",
                        "receivedJustifications",
                        "receivedPrematureCommitments",
                    ] {
                        if let Some(value) = status.get(field).and_then(Value::as_u64) {
                            received.push(format!("{field}={value}"));
                        }
                    }
                    let waited = received_field
                        .and_then(|field| {
                            status
                                .get(field)
                                .and_then(Value::as_u64)
                                .map(|value| format!(" waited_{field}={value}"))
                        })
                        .unwrap_or_default();
                    state = format!("phase={phase:?} {}{}", received.join(","), waited);
                }

                if let Some(group) =
                    status.get("quorumConnections").and_then(Value::as_array).and_then(|groups| {
                        groups.iter().find(|group| {
                            group.get("llmqType").and_then(Value::as_str) == Some(llmq_type)
                                && group.get("quorumHash").and_then(Value::as_str)
                                    == Some(quorum_hash)
                        })
                    })
                {
                    let peers = group
                        .get("quorumConnections")
                        .and_then(Value::as_array)
                        .map(|peers| {
                            peers
                                .iter()
                                .map(|peer| {
                                    let hash = peer
                                        .get("proTxHash")
                                        .and_then(Value::as_str)
                                        .unwrap_or("?");
                                    let connected = peer
                                        .get("connected")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    format!("{hash}:{connected}")
                                })
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default();
                    connections = format!("connections=[{peers}]");
                }
            }
            members.push(format!("mn{index}{{{state}; {connections}}}"));
        }

        format!(
            "wait_budget={}s load1={} llmq_type={} quorum={} states=[{}]",
            timeout_secs,
            load1,
            llmq_type,
            quorum_hash,
            members.join("; ")
        )
    }

    /// Wait for at least `expected_count` entries of `llmq_type` to appear in
    /// the controller's `quorum list` output.
    fn wait_for_quorum_list_count(
        &self,
        llmq_type: &str,
        expected_count: usize,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);

        while start.elapsed() < timeout {
            if let Some(qlist) = self.controller.try_rpc_call("quorum", &["list".into(), 10.into()])
            {
                let count =
                    qlist.get(llmq_type).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                if count >= expected_count {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// Mine a single block and then call `on_block_mined` with the controller
    /// reference and the resulting block height.
    fn mine_block_then_notify<F: FnMut(&DashCoreNode, u32)>(&mut self, on_block_mined: &mut F) {
        self.move_blocks(1);
        let height = self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .expect("getblockcount") as u32;
        on_block_mined(&self.controller, height);
    }

    /// Mine a single block, wait for it to be ChainLocked, then call the hook.
    ///
    /// The ChainLock wait guarantees the block's CbTx `bestCLSignature` is
    /// populated, which is required whenever the block is later referenced as
    /// a QRInfo rotating-quorum lookup target (`cycleBlock - quorumIndex - WORK_DIFF_DEPTH`).
    ///
    /// A missed ChainLock within `cl_timeout_secs` is logged as a warning and
    /// the method returns normally.
    fn mine_block_with_cl_then_notify<F: FnMut(&DashCoreNode, u32)>(
        &mut self,
        on_block_mined: &mut F,
        cl_timeout_secs: u64,
    ) {
        self.move_blocks(1);
        let best_hash = self.controller.get_best_block_hash();
        if !self.wait_for_chainlocked_block(&best_hash, cl_timeout_secs) {
            warn!("ChainLock for {} not received within {}s", best_hash, cl_timeout_secs);
        }
        let height = self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .expect("getblockcount") as u32;
        on_block_mined(&self.controller, height);
    }

    /// Mine a complete DKG cycle and return the quorum hash if successful.
    ///
    /// Orchestrates all 6 DKG phases, mines the commitment block, and verifies
    /// the quorum appears in `quorum list`.
    ///
    /// In regtest, `llmq_test` (type 100, 3 members) and `llmq_test_platform`
    /// (type 106) reliably produce commitments. `llmq_test_dip0024` (type 103,
    /// 4 members, minSize=4) requires all masternodes to succeed and is fragile
    /// in live orchestration (pre-generated data has DIP0024 quorums from
    /// controlled generation).
    ///
    /// ChainLocks use `llmq_test` in regtest, so new DKG cycles enable ChainLock
    /// signing. QRInfo for rotated quorums references the pre-generated DIP0024
    /// quorum history.
    ///
    /// Returns `Err` describing which RPC or DKG wait failed or timed out.
    /// Requires the full network to be running (controller + masternodes).
    pub fn mine_dkg_cycle(&mut self) -> Result<BlockHash, String> {
        self.mine_dkg_cycle_with_hook(|_, _| {})
    }

    /// Mine a complete DKG cycle, invoking `on_block_mined` after every block
    /// mined past the cycle alignment point.
    ///
    /// Blocks mined to align the chain to the next DKG cycle boundary do *not*
    /// trigger the hook — alignment is an implementation detail. The hook is
    /// called for every subsequent block that advances a DKG phase, the
    /// commitment block, and every maturity block.
    ///
    /// The hook receives a shared reference to the controller node so it can
    /// issue RPC calls (for example `send_to_address`) from inside the cycle.
    ///
    /// Returns `Err` describing which RPC or DKG wait failed or timed out.
    /// Panics if a masternode's `mnsync` cannot finish or `getblockcount` fails.
    pub fn mine_dkg_cycle_with_hook<F>(&mut self, on_block_mined: F) -> Result<BlockHash, String>
    where
        F: FnMut(&DashCoreNode, u32),
    {
        self.replace_imported_quorums()?;
        self.mine_dkg_cycle_inner(on_block_mined).inspect_err(|e| warn!("DKG cycle failed: {e}"))
    }

    /// Mines the DKG cycle that a network of imported masternodes needs before its first one.
    ///
    /// Two `llmq_test` quorums are active, and the block's height decides which of them signs its
    /// ChainLock. The import brings no shares of the fixture's quorums, so with only one cycle
    /// mined about half of the blocks get none. Does nothing on dashd or once it has run.
    fn replace_imported_quorums(&mut self) -> Result<(), String> {
        if std::mem::take(&mut self.imported_quorums) {
            self.mine_dkg_cycle_inner(|_, _| {}).inspect_err(|e| warn!("DKG cycle failed: {e}"))?;
            self.expected_height = self.controller.get_block_count();
        }
        Ok(())
    }

    fn mine_dkg_cycle_inner<F>(&mut self, mut on_block_mined: F) -> Result<BlockHash, String>
    where
        F: FnMut(&DashCoreNode, u32),
    {
        assert!(!self.masternodes.is_empty(), "mine_dkg_cycle requires masternodes to be running");
        for mn in &self.masternodes {
            force_finish_mnsync(mn);
        }
        wait_for_masternodes_ready(&self.controller, &self.masternodes)?;

        // Both llmq_test (100) and llmq_test_dip0024 (103) share the same DKG
        // interval so their cycles run simultaneously. We track phases using
        // llmq_test (3 members, easier to satisfy) and then verify that the
        // rotated type also produced a quorum.
        let dkg_interval = self.metadata.dkg_interval as u64;
        let current_height = self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .expect("getblockcount");

        // Align to the next DKG cycle boundary. Each alignment block waits for
        // ChainLock so its CbTx carries a valid `bestCLSignature` for later
        // QRInfo rotating-quorum lookups.
        let remainder = current_height % dkg_interval;
        if remainder != 0 {
            let skip = dkg_interval - remainder;
            debug!("Aligning to DKG boundary: mining {} blocks with CL wait", skip);
            for _ in 0..skip {
                self.mine_block_with_cl_then_notify(&mut |_, _| {}, 15);
            }
        }

        // The quorum hash is the best block hash at the cycle start
        let quorum_hash = self.controller.get_best_block_hash();
        let quorum_hash_str = quorum_hash.to_string();
        info!("Starting DKG cycle, quorum_hash={}", quorum_hash_str);

        // Do NOT activate SPORK_21_QUORUM_ALL_CONNECTED. Upstream Dash Core
        // functional tests (`p2p_instantsend.py`, `feature_llmq_is_*.py`,
        // `feature_llmq_rotation.py`) all run with SPORK_21 OFF, which keeps
        // `GetQuorumConnections` on the default power-of-2-gap mesh in
        // `GetQuorumRelayMembers`.
        //
        // With SPORK_21 ON, `GetQuorumConnections` instead uses
        // `DeterministicOutboundConnection` to pick an asymmetric set. With
        // only 4 MNs and our fixed pre-generated proTxHashes it happens that
        // one MN (the `SelectMemberForRecovery` winner) is the outbound
        // initiator for all three pairs, so the other three never put it into
        // their `masternodeQuorumRelayMembers` set. They never send
        // `QSENDRECSIGS` to it (`CMNAuth::ProcessMessage`,
        // `SetMasternodeQuorumRelayMembers`), so its `peer->m_wants_recsigs`
        // stays false for every peer. When that MN recovers the input-lock
        // signature, `PeerManagerImpl::RelayRecoveredSig` iterates its peers
        // and finds none with `m_wants_recsigs==true`, so the recovered
        // signature never reaches the other three MNs, they never run
        // `TrySignInstantSendLock`, and the ISLOCK session stays stuck at a
        // single sigshare.
        let sporks = self.controller.try_rpc_call("spork", &["show".into()]).ok_or_else(|| {
            format!("spork show RPC failed on controller (quorum {quorum_hash_str})")
        })?;
        let spork23_active = sporks
            .get("SPORK_23_QUORUM_POSE")
            .and_then(|v| v.as_i64())
            .is_some_and(|value| value <= 1);

        // Per-MN expected counts:
        //   - `LLMQ_TEST` is non-rotating, size 3 on regtest, so 3 members.
        //   - `LLMQ_TEST_DIP0024` is rotating, size 4 on regtest, so 4 members
        //     for each of the 2 rotating quorum indices (q_0 and q_1).
        let expected_members_test = 3;
        let expected_members_dip24 = 4;

        if !self.wait_for_quorum_connections(
            "llmq_test",
            &quorum_hash_str,
            EXPECTED_QUORUM_CONNECTIONS,
            expected_members_test,
            60,
        ) {
            return Err(format!(
                "quorum connections timed out for llmq_test (quorum {quorum_hash_str}) after 60s; {}",
                self.dkg_wait_diagnostic("llmq_test", &quorum_hash_str, 60, None)
            ));
        }
        if !self.wait_for_quorum_connections(
            "llmq_test_dip0024",
            &quorum_hash_str,
            EXPECTED_QUORUM_CONNECTIONS,
            expected_members_dip24,
            60,
        ) {
            return Err(format!(
                "quorum connections timed out for llmq_test_dip0024 (quorum {quorum_hash_str}) after 60s; {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &quorum_hash_str, 60, None)
            ));
        }
        if spork23_active {
            if !self.wait_for_masternode_probes("llmq_test", &quorum_hash_str, 30) {
                return Err(format!(
                    "masternode probes timed out for llmq_test (quorum {quorum_hash_str}) after 30s; {}",
                    self.dkg_wait_diagnostic("llmq_test", &quorum_hash_str, 30, None)
                ));
            }
            if !self.wait_for_masternode_probes("llmq_test_dip0024", &quorum_hash_str, 30) {
                return Err(format!(
                    "masternode probes timed out for llmq_test_dip0024 (quorum {quorum_hash_str}) after 30s; {}",
                    self.dkg_wait_diagnostic("llmq_test_dip0024", &quorum_hash_str, 30, None)
                ));
            }
        }

        let q0_hash_str = quorum_hash_str.clone();
        if !self.wait_for_quorum_phase(
            "llmq_test",
            &q0_hash_str,
            1,
            expected_members_test,
            None,
            0,
            30,
        ) {
            return Err(format!(
                "quorum phase 1 timed out for llmq_test (quorum {q0_hash_str}) after 30s; {}",
                self.dkg_wait_diagnostic("llmq_test", &q0_hash_str, 30, None)
            ));
        }
        if !self.wait_for_quorum_phase(
            "llmq_test_dip0024",
            &q0_hash_str,
            1,
            expected_members_dip24,
            None,
            0,
            30,
        ) {
            return Err(format!(
                "quorum phase 1 timed out for llmq_test_dip0024 q_0 (quorum {q0_hash_str}) after 30s; {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &q0_hash_str, 30, None)
            ));
        }

        self.mine_block_then_notify(&mut on_block_mined);
        let q1_hash = self.controller.get_best_block_hash();
        let q1_hash_str = q1_hash.to_string();

        if !self.wait_for_quorum_phase(
            "llmq_test_dip0024",
            &q1_hash_str,
            1,
            expected_members_dip24,
            None,
            0,
            30,
        ) {
            return Err(format!(
                "quorum phase 1 timed out for llmq_test_dip0024 q_1 (quorum {q1_hash_str}) after 30s; {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &q1_hash_str, 30, None)
            ));
        }
        if !self.wait_for_quorum_connections(
            "llmq_test_dip0024",
            &q1_hash_str,
            EXPECTED_QUORUM_CONNECTIONS,
            expected_members_dip24,
            30,
        ) {
            return Err(format!(
                "quorum connections timed out for llmq_test_dip0024 q_1 (quorum {q1_hash_str}) after 30s; {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &q1_hash_str, 30, None)
            ));
        }
        if spork23_active && !self.wait_for_masternode_probes("llmq_test_dip0024", &q1_hash_str, 30)
        {
            return Err(format!(
                "masternode probes timed out for llmq_test_dip0024 q_1 (quorum {q1_hash_str}) after 30s; {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &q1_hash_str, 30, None)
            ));
        }

        self.mine_block_then_notify(&mut on_block_mined);

        // Phases 2-6: interleave q_0 and q_1 with one block between each wait.
        // LLMQ_TEST is tracked alongside q_0 only (non-rotating, single session).
        let phase_checks: [(u64, Option<&str>, u64, u64); 5] = [
            (2, Some("receivedContributions"), 0, 30),
            (3, Some("receivedComplaints"), 0, 30),
            (4, Some("receivedJustifications"), 0, 30),
            (5, Some("receivedPrematureCommitments"), 0, 30),
            (6, None, 0, 45),
        ];
        for (phase, field, _count, timeout_secs) in phase_checks {
            let dip24_count = match phase {
                2 | 5 => expected_members_dip24 as u64,
                _ => 0,
            };
            let test_count = match phase {
                2 | 5 => expected_members_test as u64,
                _ => 0,
            };

            if phase < 6
                && !self.wait_for_quorum_phase(
                    "llmq_test",
                    &q0_hash_str,
                    phase,
                    expected_members_test,
                    field,
                    test_count,
                    timeout_secs,
                )
            {
                return Err(format!(
                    "quorum phase {phase} timed out for llmq_test (quorum {q0_hash_str}) after {timeout_secs}s; {}",
                    self.dkg_wait_diagnostic("llmq_test", &q0_hash_str, timeout_secs, field)
                ));
            }
            if phase == 6
                && !self.wait_for_quorum_phase(
                    "llmq_test",
                    &q0_hash_str,
                    phase,
                    expected_members_test,
                    None,
                    0,
                    timeout_secs,
                )
            {
                return Err(format!(
                    "quorum phase 6 timed out for llmq_test (quorum {q0_hash_str}) after {timeout_secs}s; {}",
                    self.dkg_wait_diagnostic("llmq_test", &q0_hash_str, timeout_secs, None)
                ));
            }
            if !self.wait_for_quorum_phase(
                "llmq_test_dip0024",
                &q0_hash_str,
                phase,
                expected_members_dip24,
                field,
                dip24_count,
                timeout_secs,
            ) {
                return Err(format!(
                    "quorum phase {phase} timed out for llmq_test_dip0024 q_0 (quorum {q0_hash_str}) after {timeout_secs}s; {}",
                    self.dkg_wait_diagnostic(
                        "llmq_test_dip0024",
                        &q0_hash_str,
                        timeout_secs,
                        field,
                    )
                ));
            }
            // Phase 6 only reports the phase: the llmq_test commitment may not
            // be on the controller yet, and the block would get a null one.
            if phase == 6
                && !self.wait_for_minable_commitment(
                    LLMQType::LlmqtypeTest,
                    &q0_hash_str,
                    timeout_secs,
                )
            {
                return Err(format!(
                    "minable commitment timed out for llmq_test (quorum {q0_hash_str}) after {timeout_secs}s; {}",
                    self.dkg_wait_diagnostic("llmq_test", &q0_hash_str, timeout_secs, None)
                ));
            }
            self.mine_block_then_notify(&mut on_block_mined);

            if !self.wait_for_quorum_phase(
                "llmq_test_dip0024",
                &q1_hash_str,
                phase,
                expected_members_dip24,
                field,
                dip24_count,
                timeout_secs,
            ) {
                return Err(format!(
                    "quorum phase {phase} timed out for llmq_test_dip0024 q_1 (quorum {q1_hash_str}) after {timeout_secs}s; {}",
                    self.dkg_wait_diagnostic(
                        "llmq_test_dip0024",
                        &q1_hash_str,
                        timeout_secs,
                        field,
                    )
                ));
            }
            self.mine_block_then_notify(&mut on_block_mined);
        }

        // Commitments are mined into phase blocks once the mining window opens. Polling
        // the minable-commitment queue would miss them, so mining one more block here
        // forces any pending commitment on-chain.
        self.bump_mocktime(1);
        self.controller.get_block_template();
        self.mine_block_then_notify(&mut on_block_mined);

        if !self.wait_for_quorum_list_count("llmq_test", 1, 15) {
            return Err(format!(
                "quorum list held fewer than 1 llmq_test quorum after 15s (cycle {quorum_hash_str}); {}",
                self.dkg_wait_diagnostic("llmq_test", &quorum_hash_str, 15, None)
            ));
        }

        if !self.wait_for_quorum_list_count("llmq_test_dip0024", 2, 15) {
            return Err(format!(
                "quorum list held fewer than 2 llmq_test_dip0024 quorums after 15s (cycle {q0_hash_str}, {q1_hash_str}); {}",
                self.dkg_wait_diagnostic("llmq_test_dip0024", &q0_hash_str, 15, None)
            ));
        }

        // Mine maturity blocks past this cycle's DKG mining window. Each block
        // waits for its ChainLock so the CbTx carries a valid
        // `bestCLSignature` for next-cycle rotating-quorum lookups.
        let dkg_interval = self.metadata.dkg_interval;
        let cycle_start = (self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32
            / dkg_interval)
            * dkg_interval;
        // LLMQ_TEST_DIP0024 mining window end, sourced from the quorum type
        // so an `-llmqtestparams` regtest override would be honoured.
        let mining_window_end =
            LLMQType::LlmqtypeTestDIP0024.dkg_window_at_cycle(cycle_start).mining_end;
        for _ in 0..8 {
            self.mine_block_with_cl_then_notify(&mut on_block_mined, 15);
        }
        while let Some(h) = self
            .controller
            .try_rpc_call("getblockcount", &[])
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
        {
            if h > mining_window_end {
                break;
            }
            self.mine_block_with_cl_then_notify(&mut on_block_mined, 15);
        }

        info!("DKG cycle complete: quorum_hash={}", quorum_hash_str);
        Ok(quorum_hash)
    }

    /// Wait for a specific block to become ChainLocked on the controller.
    pub fn wait_for_chainlocked_block(
        &mut self,
        block_hash: &BlockHash,
        timeout_secs: u64,
    ) -> bool {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let block_hash_str = block_hash.to_string();

        let mut poll_iter: u32 = 0;
        while start.elapsed() < timeout {
            if let Some(block) =
                self.controller.try_rpc_call("getblock", &[block_hash_str.clone().into()])
            {
                let confirmed = block.get("confirmations").and_then(|v| v.as_i64()).unwrap_or(0);
                let chainlocked = block.get("chainlock").and_then(|v| v.as_bool()).unwrap_or(false);
                if confirmed > 0 && chainlocked {
                    return true;
                }
            }
            // Bump mocktime every 10 polls (~1s) to nudge the CL scheduler without
            // over-advancing the signing-session clock.
            if poll_iter.is_multiple_of(5) {
                self.bump_mocktime(1);
            }
            poll_iter += 1;
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// Mine blocks and wait for each newly mined block to become ChainLocked.
    ///
    /// Mining one block at a time matches Dash Core's own functional tests more
    /// closely than mining a batch and polling `getbestchainlock`, and avoids
    /// depending on an RPC that returns an error before the first ChainLock exists.
    pub fn mine_blocks_and_wait_for_chainlock(
        &mut self,
        block_count: u64,
        timeout_secs: u64,
    ) -> Option<u32> {
        let mut last_chainlocked_height = None;

        for _ in 0..block_count {
            self.bump_mocktime(1);
            let addr = self.controller.get_new_address();
            let block_hash = self
                .controller
                .generate_blocks(1, &addr)
                .into_iter()
                .next()
                .expect("generated block hash");
            self.wait_for_sync();

            if self.wait_for_chainlocked_block(&block_hash, timeout_secs) {
                let height = self
                    .controller
                    .try_rpc_call("getblock", &[block_hash.to_string().into()])
                    .and_then(|b| b.get("height").and_then(|h| h.as_u64()))
                    .map(|h| h as u32)
                    .expect("getblock height");
                info!("ChainLock found at height {}", height);
                last_chainlocked_height = Some(height);
            } else {
                warn!("ChainLock for {} not received within {}s", block_hash, timeout_secs);
            }
        }

        last_chainlocked_height
    }
}

/// Connect each masternode to the controller only. Intra-quorum (MN↔MN)
/// connections are established by dashd's own `EnsureQuorumConnections` logic
/// after quorum formation, matching Dash Core's functional test framework
/// (`test/functional/test_framework/test_framework.py`, comment: "masternodes
/// should take care of intra-quorum connections themselves").
///
/// Pre-wiring MN↔MN via `addnode` here is harmful: those manual connections
/// bypass the `EnsureQuorumConnections` → `SetMasternodeQuorumRelayMembers` →
/// `QSENDRECSIGS` handshake, so `peer->m_wants_recsigs` stays false on the
/// inbound side. `PeerManagerImpl::RelayRecoveredSig(proactive=true)` then
/// skips those peers, and recovered input-lock signatures never propagate to
/// every quorum member, which starves ISLOCK signing of shares.
async fn connect_all_nodes(controller: &DashCoreNode, masternodes: &[DashCoreNode]) {
    let controller_p2p: Value = format!("127.0.0.1:{}", controller.p2p_port()).into();

    for mn in masternodes {
        mn.try_rpc_call("addnode", &[controller_p2p.clone(), "add".into()]);
    }

    // A socket can appear before verack. Advancing mocktime then expires the handshake.
    wait_for_peers(controller, masternodes.len(), |peer| {
        peer["bytesrecv_per_msg"]["pong"].as_u64().is_some_and(|bytes| bytes > 0)
    })
    .await;
}

fn set_mn_thread_active(node: &DashCoreNode, active: bool) {
    let client = node.rpc_client_for_wallet("");
    let actual: bool = client.call("setmnthreadactive", &[active.into()]).unwrap_or_else(|e| {
        panic!("setmnthreadactive failed on {}: {e}", node.datadir().display())
    });
    assert_eq!(
        actual,
        active,
        "setmnthreadactive returned the wrong state on {}",
        node.datadir().display()
    );
}

/// Waits until each connection of `node` has sent and received something since `time`, but for one
/// whose handshake is not done.
async fn wait_for_live_peers(node: &DashCoreNode, time: u64) {
    let client = node.rpc_client_for_wallet("");
    let start = Instant::now();
    loop {
        let peers: Vec<Value> = client
            .call("getpeerinfo", &[])
            .unwrap_or_else(|e| panic!("getpeerinfo failed on {}: {e}", node.datadir().display()));
        let since = |peer: &Value, field: &str| peer[field].as_u64().is_some_and(|at| at >= time);
        let mut known = peers.iter().filter(|p| p["bytesrecv_per_msg"]["verack"].is_u64());
        if known.all(|peer| since(peer, "lastsend") && since(peer, "lastrecv")) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "a connection of {} is silent since {time}: {peers:?}",
            node.datadir().display()
        );
        time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_peers(node: &DashCoreNode, expected: usize, ready: impl Fn(&Value) -> bool) {
    let client = node.rpc_client_for_wallet("");
    let start = Instant::now();
    loop {
        let peers: Vec<Value> = client
            .call("getpeerinfo", &[])
            .unwrap_or_else(|e| panic!("getpeerinfo failed on {}: {e}", node.datadir().display()));
        let count = peers.iter().filter(|peer| ready(peer)).count();
        if count >= expected {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{} has {count} ready peers, expected {expected}",
            node.datadir().display()
        );
        time::sleep(Duration::from_millis(100)).await;
    }
}

fn setup_transaction_time() -> u64 {
    let now = UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
    now.saturating_sub(WAIT_FOR_ISLOCK_SECONDS + 1)
}

/// Waits until each of `nodes`, which started empty, has the controller's best block.
async fn wait_for_chain(controller: &DashCoreNode, nodes: &[&DashCoreNode]) {
    let tip = controller.get_best_block_hash();
    let start = Instant::now();
    for node in nodes {
        while node.get_best_block_hash() != tip {
            assert!(
                start.elapsed() < front::FOLLOW_TIMEOUT,
                "{} did not reach {tip}: height {}",
                node.datadir().display(),
                node.get_block_count()
            );
            time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// `protx update_service` from the controller's wallet: `mn_info`'s service to `127.0.0.1:port`.
fn update_service(
    controller: &DashCoreNode,
    metadata: &NetworkMetadata,
    mn_info: &MasternodeInfo,
    port: u16,
) -> Result<Value, impl std::fmt::Display> {
    // Wallet-aware client needed because protx update_service sends a transaction
    let client = controller.rpc_client_for_wallet(&metadata.controller.wallet);
    let new_addr = format!("127.0.0.1:{port}");
    info!("Updating {} service address to {}", mn_info.datadir, new_addr);
    client.call(
        "protx",
        &[
            "update_service".into(),
            mn_info.pro_tx_hash.clone().into(),
            new_addr.into(),
            mn_info.bls_private_key.clone().into(),
        ],
    )
}

/// Update each masternode's registered service address to its loopback P2P port.
///
/// The proTx entries from generation reference the original ports. After restarting
/// with different ports, we need to call `protx update_service` so that dashd can
/// establish quorum connections between masternodes at the correct addresses.
fn update_mn_service_addresses(
    controller: &DashCoreNode,
    services: &[(&MasternodeInfo, u16)],
    metadata: &NetworkMetadata,
) {
    // Backdate the updates so they can be mined at wall time.
    controller.set_mocktime(setup_transaction_time());

    let mut failures = Vec::new();
    for (mn_info, port) in services {
        if let Err(e) = update_service(controller, metadata, mn_info, *port) {
            failures.push(format!("{}: {}", mn_info.datadir, e));
        }
    }
    assert!(
        failures.is_empty(),
        "protx update_service failed for {} masternode(s): {:?}",
        failures.len(),
        failures
    );

    controller.set_mocktime(0);
    let addr = controller.get_new_address();
    controller.generate_blocks(1, &addr);
    info!("Service addresses updated and confirmed");
}

/// `masternode status` reports READY and this node's tip hash is the controller's.
///
/// READY on an older tip has not re-run active-masternode Init for the latest
/// block, so a peer that connected first never receives MNAUTH.
fn masternode_ready_at_tip(status: &Value, mn_tip: &str, controller_tip: &str) -> bool {
    status.get("state").and_then(Value::as_str) == Some("READY") && mn_tip == controller_tip
}

/// Poll until every masternode is READY at the controller's tip, or 60s elapse.
///
/// The error names each masternode that is not READY, with its state, its tip
/// height, and the controller's height.
fn wait_for_masternodes_ready(
    controller: &DashCoreNode,
    masternodes: &[DashCoreNode],
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let controller_tip = controller
            .try_rpc_call("getbestblockhash", &[])
            .and_then(|value| value.as_str().map(str::to_owned));
        let mut not_ready = Vec::new();
        for (index, mn) in masternodes.iter().enumerate() {
            let status = mn.try_rpc_call("masternode", &["status".into()]);
            let mn_tip = mn
                .try_rpc_call("getbestblockhash", &[])
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            let ready = match (&status, &controller_tip) {
                (Some(status), Some(controller_tip)) => {
                    masternode_ready_at_tip(status, &mn_tip, controller_tip)
                }
                _ => false,
            };
            if ready {
                continue;
            }
            let state = status
                .as_ref()
                .and_then(|status| status.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("missing");
            let height = mn
                .try_rpc_call("getblockcount", &[])
                .and_then(|value| value.as_u64())
                .map_or_else(|| "missing".to_owned(), |height| height.to_string());
            not_ready.push(format!(
                "masternode-{index} (RPC port {}): state={state} height={height}",
                mn.rpc_port()
            ));
        }
        if not_ready.is_empty() && controller_tip.is_some() {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(60) {
            let controller_height = controller
                .try_rpc_call("getblockcount", &[])
                .and_then(|value| value.as_u64())
                .map_or_else(|| "missing".to_owned(), |height| height.to_string());
            let tip = if controller_tip.is_none() {
                "; controller best block hash missing"
            } else {
                ""
            };
            return Err(format!(
                "masternodes not READY after 60s (controller height {controller_height}){tip}: {}",
                not_ready.join("; ")
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Core v24 and rdashd start without the generated sporks: dashd 23.1 wrote them in an older format
/// of sporks.dat. The controller signs those it misses, and every masternode takes them.
// Core: src/spork.cpp:20 at v24.0.7
fn switch_on_generated_sporks(controller: &DashCoreNode, masternodes: &[DashCoreNode]) {
    let is_on = |node: &DashCoreNode, name| node.rpc_call("spork", &["show".into()])[name] == 0;
    for name in GENERATED_SPORKS {
        if is_on(controller, name) {
            continue;
        }
        controller.rpc_call("sporkupdate", &[name.into(), 0.into()]);
        for mn in masternodes {
            let start = Instant::now();
            while !is_on(mn, name) {
                assert!(start.elapsed() < Duration::from_secs(60), "a masternode misses {name}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Advance a node's masternode sync state until `mnsync status` reports `IsSynced: true`.
///
/// Dash Core's functional tests do the same after every node start (v24.0.2
/// test/functional/test_framework/util.py:578-585): a masternode opens and accepts no
/// quorum connections until its blockchain sync asset completes.
fn force_finish_mnsync(node: &DashCoreNode) {
    const MAX_NEXT_STEPS: usize = 10;
    let mut steps = 0;
    loop {
        let status = node.try_rpc_call("mnsync", &["status".into()]);
        if status.as_ref().and_then(|s| s.get("IsSynced").and_then(Value::as_bool)) == Some(true) {
            return;
        }
        if steps == MAX_NEXT_STEPS {
            let last = status.map_or_else(|| "missing".to_owned(), |s| s.to_string());
            panic!(
                "force_finish_mnsync: node {} (RPC port {}) not synced after {MAX_NEXT_STEPS} `mnsync next` steps; last status: {last}",
                node.datadir().display(),
                node.rpc_port(),
            );
        }
        node.try_rpc_call("mnsync", &["next".into()]);
        steps += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIP: &str = "00000000000000000000000000000000000000000000000000000000000000aa";
    const BEHIND: &str = "00000000000000000000000000000000000000000000000000000000000000bb";

    #[test]
    fn ready_at_the_controller_tip() {
        let status = serde_json::json!({"state": "READY"});
        assert!(masternode_ready_at_tip(&status, TIP, TIP));
    }

    #[test]
    fn ready_behind_the_controller_tip_is_not_ready() {
        let status = serde_json::json!({"state": "READY"});
        assert!(!masternode_ready_at_tip(&status, BEHIND, TIP));
    }

    #[test]
    fn non_ready_state_at_the_tip_is_not_ready() {
        let status = serde_json::json!({"state": "WAITING_FOR_PROTX"});
        assert!(!masternode_ready_at_tip(&status, TIP, TIP));
    }
}
