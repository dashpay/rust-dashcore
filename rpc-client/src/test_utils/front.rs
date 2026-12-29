//! rdashd between a suite's dashd and its SPV client: the `DASHD_FRONT=rdashd` switch.
//!
//! dashd keeps the wallet and the miner, the front follows it as its one configured peer, and
//! the client is given only the front's address. So the suites that need a wallet and blocks on
//! demand run with rdashd as the client's only peer.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dashcore::BlockHash;
use serde_json::Value;
use tokio::time::sleep;

use super::fs_helpers::copy_dir;
use super::node::{DashCoreConfig, DashCoreNode, NodeImpl, find_available_port};
use super::template::Template;

/// How long the front may take to reach dashd's tip, or to have its connection to dashd back.
pub(super) const FOLLOW_TIMEOUT: Duration = Duration::from_secs(600);
/// How long the front may take to sync a whole fixture chain for [`copy_template`]: a debug
/// rdashd takes several minutes for the 40,000 blocks.
const TEMPLATE_TIMEOUT: Duration = Duration::from_secs(3600);
const SPORK_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

/// Whether `DASHD_FRONT` puts an rdashd in front of a context's dashd. Panics on a value other
/// than `rdashd`, or none.
pub(super) fn wanted() -> bool {
    match std::env::var("DASHD_FRONT").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("") => false,
        Ok("rdashd") => true,
        other => panic!("DASHD_FRONT must be `rdashd` or unset, got {other:?}"),
    }
}

/// Fills `datadir` with a front's data directory already synced to the fixture chain `chain`, if
/// `DASHD_FRONT_CACHE` names a directory to keep those in. The first caller syncs it, from the
/// dashd at `backend` whose tip is `tip`; see [`Template`].
pub(super) async fn copy_template(chain: &str, datadir: &Path, backend: SocketAddr, tip: &str) {
    let Some(cache) = std::env::var_os("DASHD_FRONT_CACHE").map(PathBuf::from) else {
        return;
    };
    let binary = NodeImpl::Rdashd.binary().unwrap_or_else(|missing| panic!("{missing}"));
    let template = Template::lock(&cache, &binary, chain);
    if let Some(partial) = template.missing() {
        let mut front = Front::start(partial.to_path_buf(), backend, Vec::new()).await;
        front.wait_for_tip(tip, TEMPLATE_TIMEOUT).await;
        front.node.stop_launch().await;
        template.keep();
    }
    copy_dir(&template.unlock(), datadir).expect("copy the front's template");
}

/// Gives each rdashd in `nodes`, connected to `dashd`, the sporks of `dashd`, which has the spork
/// key. dashd announces only a spork it signs or receives while the peer is connected (one before
/// v24 sends the others on request, and rdashd, as Core v24, requests none), so it signs each
/// value again.
pub(super) async fn relay_sporks(dashd: &DashCoreNode, nodes: &[&DashCoreNode]) {
    if nodes.is_empty() {
        return;
    }
    let show = |node: &DashCoreNode| node.rpc_call("spork", &["show".into()]);
    let sporks = show(dashd);
    for (name, value) in sporks.as_object().expect("spork show is an object") {
        dashd.rpc_call("sporkupdate", &[name.as_str().into(), value.clone()]);
    }
    // v24 dropped two of v23.1's sporks: compare the ones the node knows.
    let relayed = |node: &Value| {
        let node = node.as_object().expect("spork show is an object");
        node.iter().all(|(name, value)| sporks[name] == *value)
    };
    let start = Instant::now();
    for node in nodes {
        while !relayed(&show(node)) {
            assert!(
                start.elapsed() < SPORK_TIMEOUT,
                "the rdashd at {} has the sporks {}, dashd {sporks}",
                node.datadir().display(),
                show(node)
            );
            sleep(POLL).await;
        }
    }
}

/// The front node, connected to the dashd behind it at `backend`.
pub(super) struct Front {
    pub(super) node: Box<DashCoreNode>,
    addr: SocketAddr,
    backend: SocketAddr,
}

impl Front {
    /// Starts rdashd in `datadir`, following the dashd at `backend`.
    pub(super) async fn start(
        datadir: PathBuf,
        backend: SocketAddr,
        extra_args: Vec<String>,
    ) -> Self {
        let binary = NodeImpl::Rdashd.binary().unwrap_or_else(|missing| panic!("{missing}"));
        let mut config =
            DashCoreConfig::new(binary, datadir, find_available_port(), find_available_port())
                .with_extra_args(vec![
                    format!("-connect={backend}"),
                    // The fixture chains' tips are old. A front in initial block download would
                    // relay no transactions.
                    format!("-maxtipage={}", i32::MAX),
                    // Regtest's default walks the whole block index at every header, which on
                    // the 40,000-block chain takes a debug build longer than the test.
                    "-checkblockindex=0".to_string(),
                ])
                .with_extra_args(extra_args);
        config.node_impl = NodeImpl::Rdashd;
        let mut node = Box::new(DashCoreNode::with_config(config));
        let addr = Box::pin(node.start()).await;
        Self {
            node,
            addr,
            backend,
        }
    }

    pub(super) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Waits until the front's tip is `tip` and its indexes have caught up with it.
    pub(super) async fn wait_for_tip(&self, tip: &str, patience: Duration) {
        let start = Instant::now();
        loop {
            let best = self.node.try_rpc_call("getbestblockhash", &[]);
            let indexes = self.node.try_rpc_call("getindexinfo", &[]);
            let indexed = indexes.as_ref().and_then(Value::as_object).is_some_and(|indexes| {
                !indexes.is_empty() && indexes.values().all(|index| index["synced"] == true)
            });
            if indexed && best.as_ref().and_then(Value::as_str) == Some(tip) {
                tracing::info!("The front reached {tip} in {:?}", start.elapsed());
                return;
            }
            assert!(
                start.elapsed() < patience,
                "the front did not reach {tip}: best block {best:?}, indexes {indexes:?}, \
                 height {:?}",
                self.node.try_rpc_call("getblockcount", &[])
            );
            sleep(POLL).await;
        }
    }

    /// Waits until the front's tip is `block`, which the dashd behind it just mined.
    pub(super) fn wait_for_block(&self, block: &BlockHash) {
        let start = Instant::now();
        while self.node.get_best_block_hash() != *block {
            assert!(start.elapsed() < FOLLOW_TIMEOUT, "the front did not reach {block}");
            std::thread::sleep(POLL);
        }
    }

    /// Hands the front a block it cannot fetch while its networking is off.
    pub(super) fn submit_block(&self, block: String) {
        let refused = self.node.rpc_call("submitblock", &[block.into()]);
        assert!(refused.is_null(), "the front did not connect the block: {refused}");
    }

    /// Invalidates `block` on the front. With its networking on, the front then connects to dashd
    /// anew: it asks a peer for no branch with less work than the best block that peer has shown.
    pub(super) fn invalidate_block(&self, block: &BlockHash) {
        self.node.invalidate_block(block);
        if !self.is_network_active() {
            return;
        }
        let backend = self.backend.to_string();
        let ids = |peers: Vec<Value>| -> Vec<Value> {
            peers.iter().filter(|p| p["addr"] == backend).map(|p| p["id"].clone()).collect()
        };
        let before = ids(self.peers());
        self.node.try_rpc_call("disconnectnode", &[backend.clone().into()]);
        let start = Instant::now();
        while ids(self.peers()).iter().any(|id| before.contains(id)) {
            assert!(start.elapsed() < FOLLOW_TIMEOUT, "the front keeps its connection to dashd");
            std::thread::sleep(POLL);
        }
        self.wait_for_peer(self.backend);
    }

    /// Gives the front the sporks of `dashd`, the node behind it. Without them the front takes no
    /// InstantSend lock and no ChainLock.
    pub(super) async fn relay_sporks(&self, dashd: &DashCoreNode) {
        relay_sporks(dashd, &[&self.node]).await;
    }

    /// Disconnects every peer except the dashd behind the front.
    pub(super) fn disconnect_all_peers(&self) {
        for peer in self.peers() {
            let addr = peer["addr"].as_str().expect("a peer's address");
            if addr != self.backend.to_string() {
                self.node.try_rpc_call("disconnectnode", &[addr.into()]);
                tracing::info!("Disconnected the front's peer {addr}");
            }
        }
    }

    /// Switches the front's networking. Switched on, it waits for the connection to dashd: a
    /// transaction dashd gets before that is never announced to the front.
    pub(super) fn set_network_active(&self, active: bool) {
        self.node.set_network_active(active);
        if active {
            self.wait_for_peer(self.backend);
        }
    }

    pub(super) fn is_network_active(&self) -> bool {
        self.node.rpc_call("getnetworkinfo", &[])["networkactive"] == true
    }

    /// Connects the front to `addr` and waits for the handshake.
    pub(super) fn connect_to_node(&self, addr: SocketAddr) {
        self.node.rpc_call("addnode", &[addr.to_string().into(), "onetry".into()]);
        self.wait_for_peer(addr);
    }

    fn wait_for_peer(&self, addr: SocketAddr) {
        let start = Instant::now();
        let connected = |peers: Vec<Value>| {
            peers.iter().any(|peer| peer["addr"] == addr.to_string() && peer["version"] != 0)
        };
        while !connected(self.peers()) {
            assert!(start.elapsed() < FOLLOW_TIMEOUT, "the front has no connection to {addr}");
            std::thread::sleep(POLL);
        }
    }

    fn peers(&self) -> Vec<Value> {
        let peers = self.node.rpc_call("getpeerinfo", &[]);
        peers.as_array().expect("getpeerinfo is an array").clone()
    }
}
