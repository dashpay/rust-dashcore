//! The node's network (P3 S6a): SB6's network core, P2a-net's connection manager and P2a-core's
//! processor with P3's block download, over V, in Core's init and shutdown order.
//!
//! - **Step 6** ([`Net::new`], [`Net::check_options`]): the network core, which loads `peers.dat`
//!   and the ban list as `CConnman` and `BanMan` do there; after the spork checks, the port and
//!   socket-address checks and the identity's `-uacomment` checks. The core's events are bound
//!   later: no peer connects before step 12.
//! - **Step 7c** ([`Net::attach`]): `PeerManager::make` and `RegisterValidationInterface(peerman)`
//!   after the chainstate load (init.cpp:2194-2199, D112): the processor over V becomes the
//!   core's events, and the listener goes on V's queue.
//! - **Step 12** ([`Net::start`]): the binds and the `-listenonion` checks, `Discover`, the
//!   `-whitelist` check, the `msghand` thread, then `CConnman::Start`, which listens (BL-327),
//!   then Tor control.
//! - **`Interrupt`** ([`Net::interrupt`]): `CConnman::Interrupt` (init.cpp:294): message
//!   processing first, then the network.
//! - **`Shutdown`** ([`Net::stop`]), after the RPC stop and before the scheduler's
//!   (init.cpp:331-354): unregister the listener; close P3's queue, so a V parked in a signal wait
//!   resumes; `StopThreads` (`msghand`, then the dial threads and accept loops); `StopNodes`
//!   (`peers.dat`, the anchors, the peers deleted, once started; the ban list always). V stops
//!   later, in `ChainSteps::shutdown`, so it serves the actor until the actor has joined (P3 §2.6).
//!
//! Dropping a [`Net`] stops it, so a failed init leaves nothing running.

pub mod active_mn;
#[cfg(test)]
pub(crate) mod amb;
mod chain;
#[cfg(test)]
mod conduct_tests;
#[cfg(all(test, feature = "dkg-runtime"))]
mod dkg_conn_tests;
#[cfg(not(feature = "dkg-runtime"))]
mod dkg_seams;
pub(crate) mod evo_serve;
#[cfg(test)]
mod fetch_tests;
mod filters;
#[cfg(test)]
mod filters_tests;
mod i2p;
mod listener;
#[cfg(test)]
mod lk1a_node;
#[cfg(test)]
mod lk1a_sim;
#[cfg(test)]
mod mn_dial_tests;
mod mn_list_changed;
mod mn_net;
#[cfg(test)]
mod mn_role;
#[cfg(test)]
mod mnauth_tests;
#[cfg(test)]
mod mnauth_wire_tests;
#[cfg(test)]
mod mnthread_tests;
pub mod mnxcheck;
#[cfg(feature = "dkg-runtime")]
pub mod net_dkg;
pub mod net_instantsend;
#[cfg(test)]
mod net_rpc_tests;
pub(crate) mod platformban;
pub mod qfcommit;
#[cfg(test)]
mod qfcommit_tests;
mod quorum_conn;
#[cfg(test)]
mod quorum_conn_tests;
pub mod quorum_net;
mod quorum_tip;
#[cfg(test)]
mod realv;
#[cfg(test)]
mod realv_peers;
pub(crate) mod tip_mn_list;
mod tor;
mod txindex;
pub mod txpool;

use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use dash_args::{ArgsManager, SettingsValue};
use dash_chain::SporkView;
use dash_clock::Clock;
use dash_netaddr::{is_bad_port, parse_u16, split_host_port_valid};
use dash_p2p::ban::DEFAULT_BAN_TIME;
use dash_p2p::local::{DEFAULT_MAX_TIME_ADJUSTMENT, LocalScore};
use dash_p2p::lookup::lookup_port;
use dash_p2p::permissions::{ConnectionDirection, parse_whitebind, parse_whitelist};
use dash_p2p::proxy::{Proxy, ProxyAddr, is_unix_socket_path};
use dash_p2p::rng::FastRandom;
use dash_p2p::{
    DialPolicy, LocalIdentity, MnDialPolicy, NetAddr, NetConfig, NetCore, NetEvents, Network,
    PeerHandle, PeerId, Permissions, Service, ServiceFlags, SubNet,
};
use dash_params::{BuriedDeployment, ChainSetup};
use dashd_chainstate::chain::{
    AbortSink, BlockFiles, LoadingFlags, ValidationInterface, ValidationSignals,
};
use dashd_chainstate::sigcache::ScriptCaches;
use dashd_chainstate::store::GlobalFailStop;
use dashd_governance::{ChainExec, NetGovernance};
use dashd_indexes::api::FilterIndexReader;
use dashd_locks::chainlock::ChainLockHandler;
use dashd_masternode::active::ActiveMasternode;
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_masternode::mnauth::MnAuthHandler;
use dashd_masternode::mnconn::{NodeMnDialPolicy, QuorumNodes, relay_member};
use dashd_masternode::sporks::{SporkHandler, SporkManager};
use dashd_masternode::sync::MasternodeSync;
use dashd_masternode::sync_net::SyncStatusHandler;
use dashd_masternode::tip::TipMnList;
use dashd_mempool::api::MempoolHandle;
use dashd_net::binds::BindOptions;
use dashd_net::capture::FileCapture;
use dashd_net::mapport::{MapPort, MapPortOptions};
use dashd_net::torcontrol::TorControl;
use dashd_net::{ConnMan, ConnManOptions, FileStore, NodeAddressRelay, StartError, SystemResolver};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity, local_services};
use dashd_p2p::processing::compact::DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN;
use dashd_p2p::processing::download::BlockDownload;
use dashd_p2p::processing::eviction::OutboundFlags;
use dashd_p2p::processing::platformban::PlatformBanHandler;
use dashd_p2p::processing::seams::{
    ChainAccess, MasternodeSeams, MnAuthSigner, NoTxIntakeHooks, NoTxPool, OverlayState,
    PlatformBans, PlatformQuorums, SeenChainLocksCleanup, SigSharesSeam, SigningSeam,
    TxIntakeHooks, TxPool,
};
use dashd_p2p::processing::serve_mnlistdiff::EvoServe;
use dashd_p2p::{MessageLoop, PeerManager, ProcessorOptions, Registry, Seams, Shared};

pub use active_mn::{ActiveTip, LocalFactsSource};

/// Step 7c's masternode services for the processor: sporks, sync, the `mnauth` handler, the
/// CoinJoin role and, on an active masternode, the share manager's slot.
type MasternodeParts<'a> =
    (&'a Arc<SporkManager>, &'a SyncParts, MnAuthHandler, CoinJoin, Option<Arc<LateSigShares>>);
pub use chain::NodeChain;
#[cfg(feature = "dkg-runtime")]
pub use dashd_quorums::dkg::seams::{DkgConnections, NoDkgConnections};
#[cfg(not(feature = "dkg-runtime"))]
pub use dkg_seams::{DkgConnections, NoDkgConnections};
use filters::FilterSlot;
pub use listener::Listener;
pub use mn_list_changed::MnAuthListChanged;
pub use mn_net::NodeMasternodeNet;
pub use quorum_conn::{NodeQuorumConnections, QuorumConnParts, QuorumScan, QuorumScanRead};
pub use quorum_tip::{QuorumConnectionsCheck, TipRef};

/// Build the masternode seams installed at Core's step 7c.
///
/// The node network half is present on every full node, with `quorum_nodes`, the node's one
/// registry, as its quorum watch. The signer is present exactly for an active masternode; a
/// disagreement is an initialization error rather than a debug-only check.
// Core: net_processing.cpp:4246-4248; net.cpp:4465-4492 at v24.0.0
pub(crate) fn masternode_seams(
    role: &MasternodeRole,
    tip: TipMnList,
    sync: Arc<MasternodeSync>,
    quorum_nodes: &Arc<QuorumNodes>,
    signer: Option<Arc<dyn MnAuthSigner>>,
) -> Result<MasternodeSeams, InitFailure> {
    if signer.is_some() != role.active() {
        return Err(InitFailure::Error(format!(
            "masternode signer presence ({}) disagrees with active role ({})",
            signer.is_some(),
            role.active()
        )));
    }
    Ok(MasternodeSeams {
        net: Arc::new(node_masternode_net(tip, sync, quorum_nodes)),
        signer,
    })
}

/// Core's `CMNAuth::ProcessMessage`, which every node runs: `active` is the node's active
/// masternode, if it is one, and the quorum relay-member answer comes from `quorum_nodes`, the
/// node's one registry.
// Core: net_processing.cpp:5801; evo/mnauth.cpp:51-177; net.cpp:4494-4506 at v24.0.0
pub(crate) fn mnauth_handler(
    metaman: &Arc<MasternodeMetaMan>,
    active: Option<Arc<ActiveMasternode>>,
    quorum_nodes: &Arc<QuorumNodes>,
) -> MnAuthHandler {
    MnAuthHandler::new(Arc::clone(metaman), active)
        .with_relay_member(relay_member(Arc::clone(quorum_nodes)))
}

/// The processor's registry before the masternode services' handlers: `getmnlistd` served from
/// `evo`, the supplied platform-ban handler, and `mnauth` when given.
// Core: net_processing.cpp:5779-5801 at v24.0.0
pub(crate) fn node_registry(
    evo: Box<dyn EvoServe>,
    platform: PlatformBanHandler,
    mnauth: Option<MnAuthHandler>,
) -> Registry {
    let mut registry = Registry::new_with_evo(evo);
    registry.register(Box::new(platform));
    if let Some(mnauth) = mnauth {
        registry.register(Box::new(mnauth));
    }
    registry
}

/// Step 12's dial policy: the processor's outbound `flags`, and the masternode loop's inputs
/// exactly when step 7c attached `mn_sync` (the masternode services).
// Core: init.cpp:2757 at v24.0.0
fn node_dial_policy(
    flags: Arc<OutboundFlags>,
    tip: &TipMnList,
    sync: Option<&Arc<MasternodeSync>>,
    quorum_nodes: &Arc<QuorumNodes>,
    metaman: &Arc<MasternodeMetaMan>,
) -> Arc<NodeDialPolicy> {
    let masternodes = sync.map(|sync| {
        NodeMnDialPolicy::new(
            tip.clone(),
            Arc::clone(sync),
            Arc::clone(quorum_nodes),
            Arc::clone(metaman),
        )
    });
    Arc::new(NodeDialPolicy {
        flags,
        masternodes,
    })
}

/// The node network seam over the published tip, `mn_sync` and the node's quorum registry as
/// its quorum watch.
// Core: net_processing.cpp:4246-4248; net.cpp:4465-4492 at v24.0.0
pub(crate) fn node_masternode_net(
    tip: TipMnList,
    sync: Arc<MasternodeSync>,
    quorum_nodes: &Arc<QuorumNodes>,
) -> NodeMasternodeNet {
    NodeMasternodeNet::with_watch(tip, sync, Arc::clone(quorum_nodes) as _)
}

/// The dial loops' policy from step 12: the processor's outbound flags and, with the masternode
/// services, the masternode loop's inputs over the published tip, `mn_sync`, the node's quorum
/// registry and `mn_metaman`, as `CConnman::Start` receives them.
// Core: init.cpp:2757; net.cpp:4013-4014, :3414-3600 at v24.0.0
struct NodeDialPolicy {
    flags: Arc<OutboundFlags>,
    masternodes: Option<NodeMnDialPolicy>,
}

impl DialPolicy for NodeDialPolicy {
    fn try_another_outbound_peer(&self) -> bool {
        self.flags.try_another_outbound_peer()
    }

    fn start_extra_block_relay_peers(&self) -> bool {
        DialPolicy::start_extra_block_relay_peers(&*self.flags)
    }

    fn masternodes(&self) -> Option<&dyn MnDialPolicy> {
        self.masternodes.as_ref().map(|mn| mn as _)
    }
}

use crate::InitFailure;
use crate::chain::Chain;
use crate::chain::MnStartup;
use crate::coinjoin::role::{Built, CoinJoin, Role, Ticks};
use crate::governance::NodeGovernance;
use crate::init::caches::{max_orphan_tx_bytes, max_upload_target};
use crate::init::checks::NetSetup;
use crate::init::consts::{
    DEFAULT_ADDRMAN_CONSISTENCY_CHECKS, DEFAULT_ASMAP_FILENAME, DEFAULT_BLOCKSONLY,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_DNSSEED, DEFAULT_LISTEN, DEFAULT_LISTEN_ONION,
    DEFAULT_NAME_LOOKUP, DEFAULT_NATPMP, DEFAULT_PEERBLOOMFILTERS, DEFAULT_PROXYRANDOMIZE,
    DEFAULT_UPNP, DEFAULT_WHITELISTFORCERELAY, DEFAULT_WHITELISTRELAY,
};
use crate::init::flags::connect_timeout_ms;
use crate::init::interaction::{Network as ParsedNetwork, parse_network};
use crate::locks::{
    CoinbaseGates, CoinbaseRoute, CoinbaseWorker, NodeClChain, NodeClVerify, SharedHandler,
    SharedRelay,
};
use crate::logging::Logger;
use crate::logging::set_thread_name;
use crate::mnsync::{SyncListener, SyncParts};
use crate::rpc::DEFAULT_SOCKET_EVENTS;
use crate::scheduler::Scheduler;
use crate::signing::LateSigning;
use crate::signing::shares::LateSigShares;
use crate::ui::Ui;

/// `ParseNetwork`'s answer as the core's network; `None` for `NET_UNROUTABLE` (unknown names).
fn p2p_network(net: ParsedNetwork) -> Option<Network> {
    Some(match net {
        ParsedNetwork::Unroutable => return None,
        ParsedNetwork::Ipv4 => Network::Ipv4,
        ParsedNetwork::Ipv6 => Network::Ipv6,
        ParsedNetwork::Onion => Network::Onion,
        ParsedNetwork::I2p => Network::I2p,
        ParsedNetwork::Cjdns => Network::Cjdns,
    })
}

/// Core's `DEFAULT_FIXEDSEEDS`.
const DEFAULT_FIXEDSEEDS: bool = true;
/// Core's `DEFAULT_PEER_CONNECT_TIMEOUT`, in seconds.
const DEFAULT_PEER_CONNECT_TIMEOUT: i64 = 60;
/// Core's `DEFAULT_MAXSENDBUFFER`, in units of 1000 bytes.
const DEFAULT_MAXSENDBUFFER: i64 = 1000;
/// Core's `DEFAULT_MAXRECEIVEBUFFER`, in units of 1000 bytes.
const DEFAULT_MAXRECEIVEBUFFER: i64 = 5000;
/// Core's `MAX_OUTBOUND_FULL_RELAY_CONNECTIONS`.
const MAX_OUTBOUND_FULL_RELAY_CONNECTIONS: usize = 8;
/// Core's `MAX_BLOCK_RELAY_ONLY_CONNECTIONS`.
const MAX_BLOCK_RELAY_ONLY_CONNECTIONS: usize = 2;
/// Core's `MAX_DESIRED_ONION_CONNECTIONS`.
const MAX_DESIRED_ONION_CONNECTIONS: usize = 2;
/// The socket tasks' workers: one, as Core runs one socket thread (`net`). A second one is woken
/// for work the first is about to take.
const NET_WORKERS: usize = 1;

/// Whether we run as an active masternode: Core's step 7c predicate, a non-empty
/// `-masternodeblsprivkey`, read at step 6 so that the network core, the processor and step 12
/// see one answer. The key is not parsed here: step 7c parses it, with Core's error, and installs
/// the signer exactly when the role is active.
// Core: init.cpp:2156
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MasternodeRole {
    active: bool,
    /// `quorums_watch` (`-watchquorums`).
    watch: bool,
}

impl MasternodeRole {
    /// The role `args` give: active when the key is set and is not the empty string. A
    /// `settings.json` value that is not a string (an array or an object) counts as active and
    /// is not reported here: Core's `GetArg` throws for it at 7c, after every step 6, 7a and 7b
    /// error. Init stops there before the role is acted on (nothing listens before step 12).
    pub fn from_args(args: &ArgsManager) -> MasternodeRole {
        MasternodeRole {
            active: args.with_setting("-masternodeblsprivkey", |value| match value {
                SettingsValue::Null => false,
                SettingsValue::Str(text) | SettingsValue::Num(text) => !text.is_empty(),
                SettingsValue::Bool(_) | SettingsValue::Arr(_) | SettingsValue::Obj(_) => true,
            }),
            watch: false,
        }
    }

    /// The role with `quorums_watch`, `-watchquorums` as Core reads it at step 7c.
    // Core: v24.0.0 src/init.cpp:2153
    pub fn watching(self, watch: bool) -> MasternodeRole {
        MasternodeRole {
            watch,
            ..self
        }
    }

    #[cfg(test)]
    pub(crate) fn with_active(self, active: bool) -> MasternodeRole {
        MasternodeRole {
            active,
            ..self
        }
    }

    /// Core's `node.active_ctx != nullptr`.
    pub fn active(&self) -> bool {
        self.active
    }

    /// Core's `node.observer_ctx != nullptr`: watching quorums without a masternode key.
    pub fn observer(&self) -> bool {
        !self.active && self.watch
    }

    /// `NetQuorum`'s `m_role`: the active context with `quorums_watch`, else the observer
    /// context, else none. The masternode's proTxHash is read later, after its `Init`.
    // Core: v24.0.0 src/init.cpp:2156-2172, :2203-2204
    pub fn quorum_role(&self) -> dashd_quorums::Role {
        if self.active {
            dashd_quorums::Role::Masternode {
                pro_tx: None,
                watching: self.watch,
            }
        } else if self.watch {
            dashd_quorums::Role::Observer
        } else {
            dashd_quorums::Role::None
        }
    }
}

/// Core's `m_active_masternode && !mn_sync.IsBlockchainSynced()`, for each accepted connection:
/// an active masternode reads `sync` live; any other node never refuses.
// Core: net.cpp:1979-1982
pub(crate) fn refuse_unsynced(
    role: &MasternodeRole,
    sync: &Arc<MasternodeSync>,
) -> Arc<dyn Fn() -> bool + Send + Sync> {
    if !role.active() {
        return Arc::new(|| false);
    }
    let sync = Arc::clone(sync);
    Arc::new(move || !sync.is_blockchain_synced())
}

/// Core's `m_masternode_connections`, which starts the `mncon` thread: `active_ctx ||
/// quorums_watch || wallet_loader`. `wallet` says whether the node has wallets, loaded or not.
// Core: v24.0.7 src/init.cpp:2639-2640
pub(crate) fn masternode_connections(role: &MasternodeRole, wallet: bool) -> bool {
    role.active() || role.watch || wallet
}

/// `-pushversion` as Core reads it into an `int`; `None` when it is not set, and on mainnet,
/// where Core does not read it.
// Core: v24.0.7 src/net_processing.cpp:1577-1580; src/evo/mnauth.cpp:36-39
fn push_version(args: &ArgsManager, params: &ChainSetup) -> Result<Option<i32>, InitFailure> {
    if params.network == dash_params::Network::Main {
        return Ok(None);
    }
    Ok(args.get_int_arg_opt("-pushversion")?.map(|version| version as i32))
}

/// The identity's options and the network core's settings from the arguments: Core's step 6
/// (`fListen`, `fDiscover`, `ignores_incoming_txs`, `GetListenPort`) and step 12 `connOptions`,
/// for the options rdashd takes. Their checks come later in step 6 ([`Net::check_options`]).
/// Step 3 has already refused a non-positive `-peertimeout` (`init/flags.rs`). The core takes its
/// whitelist here; a bad `-whitelist` entry is left out and reported at step 12, where Core
/// parses it ([`Net::start`]). The core's `m_active_masternode` is `role`'s; the processor's
/// masternode flag follows the signer step 7c installs ([`Net::attach`]).
// Core: init.cpp:1655-1657, :1713, :2606-2618, :2706-2727, net.cpp:150-174, :1888-1889
fn net_config(
    args: &ArgsManager,
    params: &Arc<ChainSetup>,
    net: &NetSetup,
    role: &MasternodeRole,
    data_dir: &Path,
) -> Result<(NetConfig, IdentityOptions), InitFailure> {
    let ident = IdentityOptions {
        ua_comments: args.get_args("-uacomment")?,
        push_version: push_version(args, params)?,
        v2_transport: net.v2_transport,
        peer_bloom_filters: args.get_bool_arg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS)?,
        // Core: init.cpp:1242-1249, before the index starts at :2306
        peer_block_filters: net.compact_filters,
        // Core: v24.0.2 src/init.cpp:2338-2351, NODE_NETWORK at step 10 unless pruning
        pruned: net.pruned,
    };
    let mut cfg = NetConfig::new(Arc::clone(params), local_services(&ident));
    let max = usize::try_from(net.max_connections).unwrap_or(0);
    cfg.max_connections = max;
    cfg.max_outbound_full_relay = MAX_OUTBOUND_FULL_RELAY_CONNECTIONS.min(max);
    cfg.max_outbound_block_relay =
        MAX_BLOCK_RELAY_ONLY_CONNECTIONS.min(max - cfg.max_outbound_full_relay);
    cfg.max_outbound_onion = MAX_DESIRED_ONION_CONNECTIONS.min(max / 2);
    cfg.peer_timeout = args.get_int_arg("-peertimeout", DEFAULT_PEER_CONNECT_TIMEOUT)?;
    cfg.send_buffer_max = buffer_size(args.get_int_arg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER)?);
    cfg.recv_flood_size =
        buffer_size(args.get_int_arg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER)?);
    // Core: v24.0.2 src/init.cpp:1513-1515, :2616
    cfg.max_outbound_limit = max_upload_target(args)?;
    cfg.ban_time = args.get_int_arg("-bantime", DEFAULT_BAN_TIME)?;
    cfg.allow_private_net = net.allow_private_net;
    cfg.dns_seed = args.get_bool_arg("-dnsseed", DEFAULT_DNSSEED)?;
    cfg.fixed_seeds = args.get_bool_arg("-fixedseeds", DEFAULT_FIXEDSEEDS)?;
    // Core: init.cpp:2615, :2724; net.cpp:2706
    cfg.force_dns_seed =
        args.get_bool_arg("-forcednsseed", crate::init::consts::DEFAULT_FORCEDNSSEED)?;
    cfg.added_nodes = args.get_args("-addnode")?;
    cfg.seed_nodes = args.get_args("-seednode")?;
    cfg.seednode_arg_set = args.is_arg_set("-seednode");
    let connect = if args.is_arg_set("-connect") {
        Some(args.get_args("-connect")?)
    } else {
        None
    };
    cfg.connect_listed = connect.as_ref().is_some_and(|c| !c.is_empty());
    cfg.connect = connect.map(|c| {
        if c == ["0"] {
            Vec::new()
        } else {
            c
        }
    });
    // Core: init.cpp:1657, net.cpp:554-559 (P5a D23)
    cfg.blocks_only = args.get_bool_arg("-blocksonly", DEFAULT_BLOCKSONLY)?;
    // Core: timedata.cpp:80
    cfg.max_time_adjustment =
        args.get_int_arg("-maxtimeadjustment", DEFAULT_MAX_TIME_ADJUSTMENT)?;
    cfg.listen = args.get_bool_arg("-listen", DEFAULT_LISTEN)?;
    cfg.discover = args.get_bool_arg("-discover", true)?;
    cfg.listen_port = listen_port(args, params)?;
    // Core: init.cpp:1365-1368 (`nConnectTimeout`, an `int`: a value that narrows to a
    // non-positive one is the default)
    cfg.connect_timeout = Duration::from_millis(
        connect_timeout_ms(args.get_int_arg("-timeout", DEFAULT_CONNECT_TIMEOUT)?).unsigned_abs(),
    );
    // Core: init.cpp:1901 (`fNameLookup`; the core adds `!HaveNameProxy()` per connection)
    cfg.name_lookup = args.get_bool_arg("-dns", DEFAULT_NAME_LOOKUP)?;
    // Every network starts reachable (`g_reachable_nets`); step 6 and step 12 apply `-onlynet`,
    // `-cjdnsreachable`, the onion proxy and `-i2psam` ([`Net::check_options`], [`Net::start`]).
    cfg.reachable_overlays = vec![Network::Onion, Network::I2p, Network::Cjdns];
    // The core takes its whitelist now; Core parses it at step 12, when CJDNS reachability is
    // known, and so does [`Net::start`] for its error.
    for (subnet, permissions, direction) in
        whitelist(args, cjdns_reachable(args)?).unwrap_or_default()
    {
        cfg.add_whitelist(subnet, permissions, direction);
    }
    cfg.whitelist_relay = args.get_bool_arg("-whitelistrelay", DEFAULT_WHITELISTRELAY)?;
    cfg.whitelist_force_relay =
        args.get_bool_arg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)?;
    // Core: addrdb.cpp:196 LoadAddrman
    cfg.check_addrman =
        (args.get_int_arg("-checkaddrman", i64::from(DEFAULT_ADDRMAN_CONSISTENCY_CHECKS))? as i32)
            .clamp(0, 1_000_000) as u32;
    // Core: init.cpp:2616
    cfg.active_masternode = role.active();
    // Core: v24.0.2 init.cpp:819; net.cpp:4885-4887, :5049-5084; net_processing.cpp:5939-5941
    if args.get_bool_arg("-capturemessages", false)? {
        cfg.capture = Some(Arc::new(FileCapture::new(data_dir)));
    }
    Ok((cfg, ident))
}

/// Core's step 6 `-asmap` load: resolves relative paths under `data_dir` (the net-specific data
/// directory), checks existence, decodes and sanity-checks the file, and logs the asmap version
/// (or `/16 prefix` when `-asmap` is not set).
// Core: init.cpp:1654-1674
fn load_asmap(args: &ArgsManager, data_dir: &Path) -> Result<Vec<bool>, InitFailure> {
    if !args.is_arg_set("-asmap") {
        tracing::info!("Using /16 prefix for IP bucketing");
        return Ok(Vec::new());
    }
    let mut asmap_path = args.get_path_arg("-asmap", Path::new(DEFAULT_ASMAP_FILENAME))?;
    if !dash_args::paths::is_absolute(&asmap_path) {
        // Match C++ `fs::path::operator/` (`gArgs.GetDataDirNet() / asmap_path`): an empty
        // relative path (from `-noasmap`) keeps a trailing separator.
        if asmap_path.as_os_str().is_empty() {
            let mut os = data_dir.as_os_str().to_os_string();
            if !os.is_empty() {
                os.push(std::path::MAIN_SEPARATOR_STR);
            }
            asmap_path = std::path::PathBuf::from(os);
        } else {
            asmap_path = data_dir.join(&asmap_path);
        }
    }
    let quoted = dash_args::strencodings::quoted(&asmap_path.to_string_lossy());
    if !dash_args::paths::exists(&asmap_path)? {
        return Err(InitFailure::Error(format!("Could not find asmap file {quoted}")));
    }
    let asmap = dash_p2p::netgroup::NetGroupManager::decode_asmap_file(&asmap_path);
    if asmap.is_empty() {
        return Err(InitFailure::Error(format!("Could not parse asmap file {quoted}")));
    }
    let version = dash_p2p::netgroup::asmap_version(&asmap);
    tracing::info!("Using asmap version {version} for IP bucketing");
    Ok(asmap)
}

/// Whether step 6 leaves CJDNS reachable: `-cjdnsreachable` is set (Core tests `IsArgSet`, so
/// `-cjdnsreachable=0` counts) and `-onlynet`, if given, names `cjdns`.
// Core: init.cpp:1870-1886
pub(crate) fn cjdns_reachable(args: &ArgsManager) -> Result<bool, InitFailure> {
    Ok(args.is_arg_set("-cjdnsreachable")
        && (!args.is_arg_set("-onlynet")
            || args.get_args("-onlynet")?.iter().any(|n| n.eq_ignore_ascii_case("cjdns"))))
}

/// A `-maxsendbuffer` or `-maxreceivebuffer` value in bytes: Core multiplies the `int64_t` by
/// 1000 and stores the product in an `unsigned int` (`CConnman::Options`), so it wraps modulo
/// 2^32 and a negative value becomes a large limit. Neither option is checked.
fn buffer_size(thousands: i64) -> usize {
    thousands.wrapping_mul(1000) as u32 as usize
}

/// The options whose values step 6 checks as socket addresses, and whether each takes a UNIX
/// socket path (`unix:<path>`).
// Core: init.cpp:1773-1799
const SOCKET_ARGS: &[(&str, bool)] = &[
    ("-i2psam", false),
    ("-onion", true),
    ("-proxy", true),
    ("-rpcbind", false),
    ("-torcontrol", false),
    ("-whitebind", false),
    ("-zmqpubhashblock", true),
    ("-zmqpubhashchainlock", true),
    ("-zmqpubhashgovernanceobject", true),
    ("-zmqpubhashgovernancevote", true),
    ("-zmqpubhashinstantsenddoublespend", true),
    ("-zmqpubhashrecoveredsig", true),
    ("-zmqpubhashtx", true),
    ("-zmqpubhashtxlock", true),
    ("-zmqpubrawblock", true),
    ("-zmqpubrawchainlock", true),
    ("-zmqpubrawchainlocksig", true),
    ("-zmqpubrawgovernancevote", true),
    ("-zmqpubrawgovernanceobject", true),
    ("-zmqpubrawinstantsenddoublespend", true),
    ("-zmqpubrawrecoveredsig", true),
    ("-zmqpubrawtx", true),
    ("-zmqpubrawtxlock", true),
    ("-zmqpubrawtxlocksig", true),
    ("-zmqpubsequence", true),
];

/// Step 6's checks of the ports and socket addresses: a set `-port` or `-rpcport` is a port
/// (`ParseUInt16`, not 0); each [`SOCKET_ARGS`] value and each `-bind` address (before its last
/// `=`) is `SplitHostPort`-valid, or a UNIX socket path where the option takes one.
// Core: init.cpp:1759-1825
fn check_socket_args(args: &ArgsManager) -> Result<(), InitFailure> {
    let invalid = |name: &str, value: &str| {
        InitFailure::Error(format!("Invalid port specified in {name}: '{value}'"))
    };
    for name in ["-port", "-rpcport"] {
        if args.is_arg_set(name) {
            let port = args.get_arg(name, "")?;
            if !parse_u16(&port).is_some_and(|n| n != 0) {
                return Err(invalid(name, &port));
            }
        }
    }
    for &(name, unix_socket) in SOCKET_ARGS {
        for addr in args.get_args(name)? {
            // Core: init.cpp:1806-1810 (HAVE_SOCKADDR_UN; ADDR_PREFIX_UNIX)
            let unix_path = cfg!(unix) && unix_socket && addr.starts_with("unix:");
            if !split_host_port_valid(&addr) && !unix_path {
                return Err(invalid(name, &addr));
            }
        }
    }
    for addr in args.get_args("-bind")? {
        let socket = addr.rfind('=').map_or(addr.as_str(), |at| &addr[..at]);
        if !split_host_port_valid(socket) {
            return Err(invalid("-bind", &addr));
        }
    }
    Ok(())
}

/// Core's `GetListenPort`: the port of the first `-bind` that names one, else of the first
/// `-whitebind` without `NoBan`, else [`port_arg`]. It is the port our addresses are advertised
/// on.
// Core: net.cpp:150-174 GetListenPort
fn listen_port(args: &ArgsManager, params: &ChainSetup) -> Result<u16, InitFailure> {
    for arg in args.get_args("-bind")? {
        if let Some(addr) = lookup_port(&arg, 0)
            && addr.port != 0
        {
            return Ok(addr.port);
        }
    }
    for arg in args.get_args("-whitebind")? {
        if let Ok((addr, perms)) = parse_whitebind(&arg)
            && !perms.has(Permissions::NO_BAN)
        {
            return Ok(addr.port);
        }
    }
    port_arg(args, params)
}

/// `-port`, else the chain's default port: the port a `-bind` without one binds on. Step 6 has
/// checked a set `-port`.
// Core: net.cpp:172-173, init.cpp:2628-2630
fn port_arg(args: &ArgsManager, params: &ChainSetup) -> Result<u16, InitFailure> {
    // `static_cast<uint16_t>`.
    Ok(args.get_int_arg("-port", i64::from(params.default_port))? as u16)
}

/// Core's `-whitelist` entries (`NetWhitelistPermissions::TryParse`), each with its direction.
/// `cjdns_reachable` is `g_reachable_nets.Contains(NET_CJDNS)`.
// Core: init.cpp:2708-2719
fn whitelist(
    args: &ArgsManager,
    cjdns_reachable: bool,
) -> Result<Vec<(SubNet, Permissions, ConnectionDirection)>, InitFailure> {
    args.get_args("-whitelist")?
        .iter()
        .map(|net| parse_whitelist(net, cjdns_reachable).map_err(InitFailure::Error))
        .collect()
}

/// Core's `BadPortWarning`.
// Core: init.cpp:2627-2633
fn bad_port_warning(prefix: &str, port: u16) -> String {
    format!(
        "{prefix} request to listen on port {port}. This port is considered \"bad\" and thus it is unlikely that any peer will connect to it. See doc/p2p-bad-ports.md for details and a full list."
    )
}

/// Step 12's binds: each `-bind` (`addr[:port]`, by default on `-port` or the chain's port, or
/// `addr[:port]=onion` on the onion target port), each `-whitebind`, `bind_on_any` without
/// either, Core's default onion target (127.0.0.1 on the onion target port) without an `=onion`
/// bind unless `-bind` is given and `-listenonion` is off (optional unless `-listenonion=1` was
/// given), then the `-listenonion` checks. Returns the binds and, with `-listenonion`, the onion
/// service's target. `warn` is `InitWarning`, called where Core warns.
// Core: init.cpp:2623-2700, torcontrol.cpp:716-721 DefaultOnionServiceTarget
fn bind_options(
    args: &ArgsManager,
    params: &ChainSetup,
    warn: &dyn Fn(&str),
) -> Result<(BindOptions, Option<Service>), InitFailure> {
    let default_bind_port = port_arg(args, params)?;
    let onion_port = args.base_params().onion_service_target_port();
    let mut opts = BindOptions::default();
    for arg in args.get_args("-bind")? {
        let bound = match arg.rfind('=') {
            None => lookup_port(&arg, default_bind_port).map(|addr| {
                if is_bad_port(addr.port) {
                    warn(&bad_port_warning("-bind", addr.port));
                }
                opts.binds.push(addr);
            }),
            Some(at) if &arg[at + 1..] == "onion" => {
                lookup_port(&arg[..at], onion_port).map(|addr| opts.onion_binds.push(addr))
            }
            Some(_) => None,
        };
        if bound.is_none() {
            return Err(InitFailure::Error(format!("Cannot resolve -bind address: '{arg}'")));
        }
    }
    for arg in args.get_args("-whitebind")? {
        opts.white_binds.push(parse_whitebind(&arg).map_err(InitFailure::Error)?);
    }
    opts.bind_on_any =
        args.get_args("-bind")?.is_empty() && args.get_args("-whitebind")?.is_empty();
    // `-port` is ignored when `-bind` or `-whitebind` is given.
    if opts.bind_on_any && args.is_arg_set("-port") && is_bad_port(default_bind_port) {
        warn(&bad_port_warning("-port", default_bind_port));
    }
    let listen_onion = args.get_bool_arg("-listenonion", DEFAULT_LISTEN_ONION)?;
    let listen_onion_explicit = listen_onion && args.is_arg_set("-listenonion");
    if opts.onion_binds.is_empty() && (opts.binds.is_empty() || listen_onion) {
        opts.onion_binds.push(Service::new(NetAddr::ipv4([127, 0, 0, 1]), onion_port));
        opts.onion_bind_optional = !listen_onion_explicit;
    }
    let mut onion_service_target = None;
    if listen_onion {
        // A wildcard listener can't tag the peers Tor forwards to it as onion.
        if opts.onion_binds.iter().any(|b| b.addr.is_bind_any()) {
            return Err(InitFailure::Error("The automatic Tor onion service cannot use a wildcard onion bind because the Tor daemon wouldn't be able to forward incoming connections to us. Use a specific address such as -bind=127.0.0.1:<port>=onion, or disable the service with -listenonion=0.".into()));
        }
        let target = opts.onion_binds[0].clone();
        if opts.onion_binds.len() > 1 {
            warn(&format!(
                "More than one onion bind address is provided. Using {target} for the automatically created Tor onion service."
            ));
        }
        onion_service_target = Some(target);
    }
    Ok((opts, onion_service_target))
}

/// The core's events, bound at step 7c: Core's `CConnman` exists from step 6 and gets its
/// message processor only at `Start` (`connOptions.m_msgproc`). Before the binding no peer
/// exists, so only a `wake` (from no one) can arrive, and it has nothing to wake.
///
/// The binding is weak: `mn_sync`'s notifier holds the core (Core's `NodeSyncNotifierImpl`
/// holds `connman` until `node.mn_sync.reset()`), and the processor holds `mn_sync`, so a strong
/// binding is a cycle that keeps the processor and its handlers' databases after shutdown.
/// [`Net::stop`] drops the processor's owners after the last peer is finalized; from then on
/// each event reaches nothing.
///
/// The second binding is `mn_sync`, which the sweep's count check resets; weak for the same
/// cycle.
// Core: v24.0.0 src/init.cpp:365, :415, :2052
#[derive(Default)]
struct LateEvents(OnceLock<Weak<dyn NetEvents>>, OnceLock<Weak<MasternodeSync>>, Option<Arc<Ui>>);

impl LateEvents {
    fn bound(&self) -> Option<Arc<dyn NetEvents>> {
        self.0.get().expect("no peer before step 12, and the processor is bound at 7c").upgrade()
    }
}

impl NetEvents for LateEvents {
    fn wake(&self) {
        if let Some(e) = self.0.get().and_then(Weak::upgrade) {
            e.wake();
        }
    }

    fn disconnected(&self, peer: PeerId) {
        if let Some(e) = self.0.get().and_then(Weak::upgrade) {
            e.disconnected(peer);
        }
    }

    fn initialize(&self, core: &NetCore, peer: &PeerHandle, our_services: ServiceFlags) {
        if let Some(e) = self.bound() {
            e.initialize(core, peer, our_services);
        }
    }

    fn finalize(&self, core: &NetCore, peer: &PeerHandle) {
        if let Some(e) = self.bound() {
            e.finalize(core, peer);
        }
    }

    /// The table emptied or stopped being empty: `mn_sync`'s unforced, notifying `Reset()`.
    // Core: v24.0.7 src/net.cpp:2243-2245
    fn num_connections_changed(&self, prev: usize, now: usize) {
        if ((now > 0 && prev == 0) || (now == 0 && prev > 0))
            && let Some(sync) = self.1.get().and_then(Weak::upgrade)
        {
            sync.reset(false, true);
        }
    }

    fn init_message(&self, message: &str) {
        if let Some(ui) = &self.2 {
            ui.init_message(message);
        }
    }
}

/// LK1a's ChainLock handler over V: Core's `ChainlockHandler` with `IsEnabled()` reading
/// `SPORK_19` live, the tip-time verifier, and the node's `AbortNode`. Nothing is seeded: the
/// seen set, the best lock and its signature start empty and are relearned only by gossip or the
/// coinbase route (manager PLAN-CHECK 2026-11-12).
// Core: chainlock/handler.cpp:43-55; chainlock/chainlock.cpp:33 at v24.0.0
fn chainlock_handler(
    chain: &Chain,
    params: &Arc<ChainSetup>,
    sporks: &Arc<SporkManager>,
    clock: &Arc<dyn Clock>,
) -> SharedHandler {
    let v = chain.handle();
    let enabled = Arc::clone(sporks);
    let cl_chain = NodeClChain::new(v.clone(), Arc::clone(chain.abort()));
    let verify = NodeClVerify::new(Arc::clone(params), v.clone());
    #[cfg(test)]
    let (cl_chain, verify) = (cl_chain.gated(chain.cl_gate()), verify.gated(chain.cl_gate()));
    SharedHandler::new(ChainLockHandler::new(cl_chain, verify, Arc::clone(clock), move || {
        enabled.chainlocks_enabled()
    }))
}

/// The coinbase route's gates: `IsBlockchainSynced()` as `synced` reads it, `IsEnabled()` reading
/// `SPORK_19` live, and V20's activation height.
// Core: chainlock/handler.cpp:104-110 at v24.0.0
pub(crate) fn coinbase_gates(
    synced: Box<dyn Fn() -> bool + Send + Sync>,
    sporks: &Arc<SporkManager>,
    params: &ChainSetup,
) -> Arc<CoinbaseGates> {
    let enabled = Arc::clone(sporks);
    Arc::new(CoinbaseGates {
        synced,
        enabled: Box::new(move || enabled.chainlocks_enabled()),
        v20_height: params.consensus.deployment_height(BuriedDeployment::V20).to_u32(),
    })
}

/// What step 7c adds: the processor over V and its listener.
struct Attached {
    shared: Arc<Shared>,
    tip_mn_list: TipMnList,
    signals: ValidationSignals,
    listener: Arc<dyn ValidationInterface>,
    /// `g_ds_notification_interface`'s `mn_sync` part (SP1), when the masternode services are on.
    sync_listener: Option<Arc<dyn ValidationInterface>>,
    /// `g_ds_notification_interface`'s `m_dstxman` part, after the `mn_sync` part.
    dstx_listener: Option<Arc<dyn ValidationInterface>>,
    /// `g_ds_notification_interface`'s `m_govman` part, after the `m_dstxman` part, and the
    /// `NetGovernance` whose jobs step 10a schedules.
    governance: Option<(Arc<dyn ValidationInterface>, NetGovernance<ChainExec>)>,
    /// The CoinJoin role step 7c installed, when the masternode services are on.
    coinjoin: Option<Role>,
    /// `g_ds_notification_interface`'s `CMNAuth` part, on every node.
    // Core: dsnotificationinterface.cpp:90-92 at v24.0.0
    list_changed: Arc<dyn ValidationInterface>,
    /// The active masternode's listener and its `am1-tip` worker, on a masternode.
    active: Option<(Arc<dyn ValidationInterface>, std::thread::JoinHandle<()>)>,
    /// `active`'s listener for its barrier.
    active_tips: Option<Weak<active_mn::ActiveTipListener>>,
    /// `NetSigning`'s recovered-signature handler, added after the processor.
    signing: Arc<LateSigning>,
    /// `NetSigning`'s share manager, on an active masternode, added after the processor.
    sig_shares: Option<Arc<LateSigShares>>,
    /// The `am1-tip` worker's exit.
    #[cfg(test)]
    active_finished: Option<Arc<active_mn::WorkerExit>>,
    /// Set once the active masternode's startup `Init` has run.
    #[cfg(test)]
    active_started: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Step 7c's active masternode, not held.
    #[cfg(test)]
    active_masternode: Option<std::sync::Weak<ActiveMasternode>>,
    /// `NetQuorum`'s tip listener and its `d-q-tip` worker, from step 7c.
    quorum_tip: Option<QuorumTip>,
    /// Built at step 7c, run from step 12.
    lp: Option<MessageLoop>,
    /// The seen-CLSIG map's cleanup, when the masternode services are on.
    chainlock_cleanup: Option<SeenChainLocksCleanup>,
    /// The ChainLock handler, when the masternode services are on: LK1a F's node tests and the
    /// ChainLock signer's local process path.
    chainlocks: Option<SharedHandler>,
    /// `mn_sync`, when the masternode services are on: step 12's accept refusal reads it.
    sync: Option<Arc<MasternodeSync>>,
}

/// `NetQuorum`'s tip listener as V's signals hold it, its worker and the worker's thread.
type QuorumTip =
    (Arc<dyn ValidationInterface>, Arc<dashd_quorums::tip::TipWorker>, std::thread::JoinHandle<()>);

/// The network from step 6 to `Shutdown`.
pub struct Net {
    rt: tokio::runtime::Runtime,
    core: Arc<NetCore>,
    events: Arc<LateEvents>,
    /// Fixed at step 6.
    role: MasternodeRole,
    /// `-maxorphantxsize` in bytes, read once at step 6.
    max_orphan_tx_bytes: usize,
    /// `-blockreconstructionextratxn`.
    max_extra_txn: i64,
    #[cfg(test)]
    extra_txn_limit: Option<usize>,
    /// `-txreconciliation`.
    tx_reconciliation: bool,
    /// `-maxtipage` in seconds, from step 3's flags ([`Net::set_max_tip_age`]).
    max_tip_age: i64,
    ident: IdentityOptions,
    identity: Option<LocalIdentity>,
    attached: Option<Attached>,
    peerman: Option<PeerManager>,
    connman: Option<Arc<ConnMan>>,
    /// Step 12's Tor control (`-listenonion`).
    tor: Option<TorControl>,
    /// `InterruptTorControl` has run.
    tor_interrupted: std::sync::atomic::AtomicBool,
    /// Step 12's port mapping (`-upnp`, `-natpmp`).
    map_port: Option<MapPort>,
    /// Core's `masternodeQuorumNodes` and `masternodeQuorumRelayMembers`: one registry for the
    /// node, as Core has one `CConnman`.
    quorum_nodes: Arc<QuorumNodes>,
    /// `NetQuorum` and the observer's `NetDKG`, which step 7c's registry takes in Core's order.
    quorum_handlers: Vec<Box<dyn dashd_p2p::NetHandler>>,
    /// Core's `GetBlockFilterIndex(BASIC)` for the compact-filter handlers.
    filters: Arc<FilterSlot>,
    /// Core's `g_txindex` for a transaction's `AlreadyHave`, until [`Net::attach`] takes it.
    txindex: Option<crate::indexes::TxIndexHandle>,
    /// The admissions' script caches, for the transaction pool's look-ahead.
    script_caches: Option<Arc<ScriptCaches>>,
    /// The handlers' `Interrupt`s that run outside the processor (DK1's `NetDKG`).
    handler_interrupts: Vec<Arc<dyn Fn() + Send + Sync>>,
    /// What step 7c builds `NetInstantSend` from, until [`Net::attach`] takes it.
    instantsend: Option<net_instantsend::IsNetParts>,
    /// GV1b's governance, for [`Net::attach`]'s `NetGovernance` and listener.
    governance: Option<Arc<NodeGovernance>>,
    /// `NetInstantSend`'s `isman` worker, from [`Net::attach`] until shutdown joins it.
    is_worker: Option<net_instantsend::IsWorker>,
    /// Whether [`Net::attach`] builds mnxcheck.
    mnxcheck_enabled: bool,
    /// mnxcheck's worker, from [`Net::attach`] until [`Net::stop`] joins it.
    mnxcheck: Option<mnxcheck::MnXCheck>,
    ds_listeners: Option<DsListeners>,
    stopped: bool,
    /// The quorum commands' owners as [`Net::attach`]'s registry left them.
    #[cfg(test)]
    quorum_owners:
        Vec<(dash_p2p::CommandString, Option<dashd_p2p::processing::registry::CoreHandler>)>,
    /// Whether the compact-filter handlers had an index when step 12 began.
    #[cfg(test)]
    pub(crate) filters_at_start: Option<bool>,
    /// [`Net::parts`] as [`Net::stop`] left them, read just before it drops the processor.
    #[cfg(test)]
    stopped_parts: Option<Parts>,
    /// A test's CoinJoin seam, which [`Net::attach`] installs over the one it built.
    #[cfg(test)]
    pub(crate) coinjoin_seam: Option<Box<dyn dashd_p2p::processing::seams::CoinJoinObjects>>,
    /// The overlay [`Net::attach`] gave the processor.
    #[cfg(test)]
    overlay: Option<Arc<dyn OverlayState>>,
}

/// The modes `-socketevents` takes on this platform.
// Core: compat/compat.h:102-112, util/sock.h:95-123
const SOCKET_EVENTS: &[&str] = if cfg!(any(target_os = "linux", target_os = "android")) {
    &["select", "poll", "epoll"]
} else if cfg!(target_os = "freebsd") {
    &["select", "poll", "kqueue"]
} else if cfg!(target_vendor = "apple") {
    &["select", "kqueue"]
} else {
    &["select"]
};

/// `-socketevents`, for `getnetworkinfo`. The network runtime waits with the platform's own call
/// (epoll, kqueue or IOCP) whatever the mode.
///
/// # Errors
///
/// Core's init error for a mode this platform does not have.
// Core: init.cpp:1690-1694
pub(crate) fn socket_events(args: &ArgsManager) -> Result<&'static str, InitFailure> {
    let mode = args.get_arg("-socketevents", DEFAULT_SOCKET_EVENTS)?;
    SOCKET_EVENTS.iter().find(|m| **m == mode).copied().ok_or_else(|| {
        let modes: Vec<_> = SOCKET_EVENTS.iter().map(|m| format!("'{m}'")).collect();
        InitFailure::Error(format!(
            "Invalid -socketevents ('{mode}') specified. Only these modes are supported: {}",
            modes.join(", ")
        ))
    })
}

impl Net {
    /// The peer logic's options, fixed at step 6.
    // Core: init.cpp:2198 (`ignores_incoming_txs`, P5a D23); net_processing.cpp:5023
    pub(crate) fn processor_options(&self) -> ProcessorOptions {
        ProcessorOptions {
            blocks_only: self.core.config().blocks_only,
            max_tip_age: self.max_tip_age,
            max_orphan_tx_bytes: self.max_orphan_tx_bytes,
            tx_reconciliation: self.tx_reconciliation,
        }
    }

    /// The size of the block download's ring of extra transactions, once attached.
    #[cfg(test)]
    pub(crate) fn extra_txn_limit(&self) -> Option<usize> {
        self.extra_txn_limit
    }

    /// The peer logic's `max_tip_age` in seconds, before [`Net::attach`] (the chain's, read once
    /// at init).
    // Core: net_processing.cpp:6388, :6803
    pub fn set_max_tip_age(&mut self, secs: i64) {
        self.max_tip_age = secs;
    }

    /// Step 6: the runtime and the network core, which loads `peers.dat` and the ban list from
    /// `data_dir` (Core's `LoadAddrman`, `BanMan`, `CConnman`). [`Net::check_options`] follows
    /// the spork checks. `role` is kept for step 7c and step 12.
    ///
    /// # Errors
    ///
    /// Core's init errors for the address files, and a runtime that cannot start.
    // Core: init.cpp:1654-1710
    pub fn new(
        args: &ArgsManager,
        params: &Arc<ChainSetup>,
        net: &NetSetup,
        role: MasternodeRole,
        clock: Arc<dyn Clock>,
        data_dir: &Path,
        ui: &Arc<Ui>,
    ) -> Result<Net, InitFailure> {
        let store = Arc::new(FileStore::new(data_dir));
        Self::with_store(args, params, net, role, clock, data_dir, ui, store)
    }

    /// [`Net::new`] with the network core's `store` in place of the files in `data_dir`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_store(
        args: &ArgsManager,
        params: &Arc<ChainSetup>,
        net: &NetSetup,
        role: MasternodeRole,
        clock: Arc<dyn Clock>,
        data_dir: &Path,
        ui: &Arc<Ui>,
        store: Arc<dyn dash_p2p::store::NetStore>,
    ) -> Result<Net, InitFailure> {
        let (mut cfg, ident) = net_config(args, params, net, &role, data_dir)?;
        let max_orphan_tx_bytes = max_orphan_tx_bytes(args)?;
        // Core: net_processing.cpp:1929, :2143
        let max_extra_txn = args
            .get_int_arg("-blockreconstructionextratxn", DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN)?;
        let tx_reconciliation = args.get_bool_arg("-txreconciliation", false)?;
        cfg.asmap = load_asmap(args, data_dir)?;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(NET_WORKERS)
            .thread_name("net")
            .on_thread_start(|| set_thread_name("net"))
            .enable_io()
            .enable_time();
        // P3's (A − B) window refuses a thread that starts or exits inside it: an idle blocking
        // thread outlives every pass.
        #[cfg(test)]
        builder.thread_keep_alive(Duration::from_secs(24 * 3600));
        let rt = builder.build().map_err(|e| InitFailure::Exception(e.to_string()))?;
        let events = Arc::new(LateEvents(OnceLock::new(), OnceLock::new(), Some(Arc::clone(ui))));
        let core = NetCore::new(
            cfg,
            rt.handle().clone(),
            store,
            Arc::new(SystemResolver::default()),
            clock,
            Arc::clone(&events) as _,
        )
        .map_err(|e| InitFailure::Error(e.to_string()))?;
        // The connection manager's constructor ends with `SetNetworkActive`.
        // Core: init.cpp:1715-1717, net.cpp:3929
        core.set_network_active(args.get_bool_arg("-networkactive", true)?);
        Ok(Net {
            rt,
            core,
            events,
            role,
            max_orphan_tx_bytes,
            max_extra_txn,
            #[cfg(test)]
            extra_txn_limit: None,
            tx_reconciliation,
            max_tip_age: dashd_p2p::processing::logic::DEFAULT_MAX_TIP_AGE,
            ident,
            identity: None,
            attached: None,
            peerman: None,
            connman: None,
            tor: None,
            tor_interrupted: std::sync::atomic::AtomicBool::new(false),
            map_port: None,
            quorum_nodes: Arc::new(QuorumNodes::default()),
            quorum_handlers: Vec::new(),
            filters: Arc::default(),
            txindex: None,
            script_caches: None,
            handler_interrupts: Vec::new(),
            instantsend: None,
            governance: None,
            is_worker: None,
            mnxcheck_enabled: false,
            mnxcheck: None,
            ds_listeners: None,
            stopped: false,
            #[cfg(test)]
            quorum_owners: Vec::new(),
            #[cfg(test)]
            filters_at_start: None,
            #[cfg(test)]
            stopped_parts: None,
            #[cfg(test)]
            coinjoin_seam: None,
            #[cfg(test)]
            overlay: None,
        })
    }

    /// Step 6's option checks, after the spork manager's: the ports and socket addresses
    /// (`check_socket_args`), the identity's `-uacomment` checks, then the reachable networks
    /// and proxies (`Net::reachability_and_proxies`).
    ///
    /// # Errors
    ///
    /// Core's init errors for the ports and socket addresses, `-uacomment`, `-onlynet`,
    /// `-proxy`, `-onion` and `-externalip`.
    // Core: init.cpp:1759-1981
    pub fn check_options(
        &mut self,
        args: &ArgsManager,
        logger: &Logger,
    ) -> Result<(), InitFailure> {
        check_socket_args(args)?;
        let identity = local_identity(&self.core.config().params, &self.ident)
            .map_err(|e| InitFailure::Error(e.to_string()))?;
        self.identity = Some(identity);
        self.reachability_and_proxies(args, logger)
    }

    /// Step 12's `-i2psam`: `None` when it is empty, else the SAM proxy, an address only
    /// (`Proxy{addr}`: no `unix:` path, no random credentials) looked up with port 7656, by name
    /// only with `-dns`.
    ///
    /// # Errors
    ///
    /// Core's init error when the lookup fails or gives an invalid address.
    // Core: init.cpp:2742-2749
    pub fn i2psam_proxy(&self, args: &ArgsManager) -> Result<Option<Proxy>, InitFailure> {
        let i2psam = args.get_arg("-i2psam", "")?;
        if i2psam.is_empty() {
            return Ok(None);
        }
        let name_lookup = self.core.config().name_lookup;
        let addr = self.rt.block_on(self.core.lookup_service(&i2psam, 7656, name_lookup));
        let Some(addr) = addr.filter(|a| a.addr.is_valid()) else {
            return Err(InitFailure::Error(format!(
                "Invalid -i2psam address or hostname: '{i2psam}'"
            )));
        };
        Ok(Some(Proxy {
            addr: ProxyAddr::Service(addr),
            randomize_credentials: false,
        }))
    }

    /// The end of step 6: `-onlynet` and `-cjdnsreachable` decide the reachable networks; the
    /// explicit `-dnsseed=1` check; `-proxy` becomes the IPv4, IPv6, CJDNS and name proxy, and
    /// the onion proxy unless `-onion` overrides it; without an onion proxy Tor is unreachable;
    /// then each `-externalip` is a local address. A proxy given by name is looked up only
    /// with `-dns`.
    // Core: init.cpp:1870-1981
    fn reachability_and_proxies(
        &self,
        args: &ArgsManager,
        logger: &Logger,
    ) -> Result<(), InitFailure> {
        let core = &self.core;
        let error = |msg: String| Err(InitFailure::Error(msg));
        let onlynet = args.is_arg_set("-onlynet");
        if onlynet {
            for net in Network::ALL {
                core.set_reachable(net, false);
            }
            for name in args.get_args("-onlynet")? {
                let Some(net) = p2p_network(parse_network(logger, &name)) else {
                    return error(format!("Unknown network specified in -onlynet: '{name}'"));
                };
                core.set_reachable(net, true);
            }
        }
        if !args.is_arg_set("-cjdnsreachable") {
            if onlynet && core.is_reachable(Network::Cjdns) {
                return error("Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided".into());
            }
            core.set_reachable(Network::Cjdns, false);
        }
        if args.get_bool_arg("-dnsseed", DEFAULT_DNSSEED)?
            && !core.is_reachable(Network::Ipv4)
            && !core.is_reachable(Network::Ipv6)
        {
            return error("Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6".into());
        }
        let name_lookup = core.config().name_lookup;
        let randomize = args.get_bool_arg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE)?;
        // A `unix:` path, else `host[:port]` (port 9050) looked up as Core's `Lookup`.
        let proxy_for = |arg: &str| -> Option<Proxy> {
            let addr = if is_unix_socket_path(arg) {
                ProxyAddr::Unix(arg.to_owned())
            } else {
                let service = self.rt.block_on(core.lookup_service(arg, 9050, name_lookup))?;
                if !service.addr.is_valid() {
                    return None;
                }
                ProxyAddr::Service(service)
            };
            Some(Proxy {
                addr,
                randomize_credentials: randomize,
            })
        };
        let mut onion_proxy = None;
        let proxy_arg = args.get_arg("-proxy", "")?;
        if !proxy_arg.is_empty() && proxy_arg != "0" {
            let Some(proxy) = proxy_for(&proxy_arg) else {
                return error(format!("Invalid -proxy address or hostname: '{proxy_arg}'"));
            };
            // Core ignores `SetProxy`'s and `SetNameProxy`'s result: `proxy_for` has already
            // refused an invalid proxy, so neither can fail.
            for net in [Network::Ipv4, Network::Ipv6, Network::Cjdns] {
                let _ = core.set_proxy(net, proxy.clone());
            }
            let _ = core.set_name_proxy(proxy.clone());
            onion_proxy = Some(proxy);
        }
        let onlynet_used_with_onion = onlynet && core.is_reachable(Network::Onion);
        let onion_arg = args.get_arg("-onion", "")?;
        if onion_arg == "0" {
            onion_proxy = None;
            if onlynet_used_with_onion {
                return error("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is explicitly forbidden: -onion=0".into());
            }
        } else if !onion_arg.is_empty() {
            let Some(proxy) = proxy_for(&onion_arg) else {
                return error(format!("Invalid -onion address or hostname: '{onion_arg}'"));
            };
            onion_proxy = Some(proxy);
        }
        match onion_proxy {
            Some(proxy) => {
                // Valid, as above.
                let _ = core.set_proxy(Network::Onion, proxy);
            }
            None => {
                // Tor control may give the onion proxy later (P8b).
                let listenonion_disabled =
                    !args.get_bool_arg("-listenonion", DEFAULT_LISTEN_ONION)?;
                if onlynet_used_with_onion && listenonion_disabled {
                    return error("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is not provided: none of -proxy, -onion or -listenonion is given".into());
                }
                core.set_reachable(Network::Onion, false);
            }
        }
        let port = core.config().listen_port;
        for arg in args.get_args("-externalip")? {
            match self.rt.block_on(core.lookup_service(&arg, port, name_lookup)) {
                Some(addr) if addr.addr.is_valid() => {
                    core.add_local(addr, LocalScore::Manual);
                }
                _ => return error(format!("Cannot resolve -externalip address: '{arg}'")),
            }
        }
        Ok(())
    }

    /// Step 7c: the processor over `chain` becomes the core's events, and the listener goes on
    /// V's signals, before step 11's ABC. The registry holds SP0's spork handler over `sporks`
    /// and SP1's `ssc` handler over `sync`'s state; the ChainLocks seam is LK1a's handler over
    /// V, its `IsEnabled()` reading `SPORK_19`, which the listener's `cl-cb` worker shares for
    /// the coinbase route (LK1a F), and the overlay reads `SPORK_2` and the sync (SP1 D9). The
    /// sync's network view counts the processor's object requests from here on. The masternode
    /// seams are `masternode_seams` over `tip`, which `Net` keeps: the node network seam on every
    /// node, `signer` as given, and an init error when its presence disagrees with the role. The
    /// registry also holds `CMNAuth`'s handler over `metaman`, `active` and the node's quorum
    /// registry (`mnauth_handler`), and `coinjoin`'s role, objects and DSTX listener. With
    /// `mempool`, one [`txpool::NodeTxPool`] over it is both the processor's transaction pool and
    /// the compact-block reconstruction's source, and [`txpool::NodeTxIntake`] posts a validated
    /// DSTX's fee delta to it and passes a rejection to the InstantSend manager; without, the
    /// processor has none of them.
    // Core: init.cpp:2194-2199, :2305; net_processing.cpp:5801 at v24.0.0
    #[allow(clippy::too_many_arguments)]
    pub fn attach(
        &mut self,
        chain: &Chain,
        files: Option<Box<dyn BlockFiles>>,
        clock: Arc<dyn Clock>,
        sporks: &Arc<SporkManager>,
        sync: &SyncParts,
        tip: TipMnList,
        signer: Option<Arc<dyn MnAuthSigner>>,
        metaman: &Arc<MasternodeMetaMan>,
        platform_quorums: Arc<dyn PlatformQuorums>,
        active: Option<Arc<ActiveMasternode>>,
        coinjoin: CoinJoin,
        mempool: Option<Arc<dyn MempoolHandle>>,
    ) -> Result<(), InitFailure> {
        let shares = active.is_some().then(|| Arc::new(LateSigShares::default()));
        let mnauth = mnauth_handler(metaman, active, &self.quorum_nodes);
        let masternode = Some((sporks, sync, mnauth, coinjoin, shares));
        self.attach_with(
            chain,
            files,
            clock,
            tip,
            masternode,
            signer,
            mempool,
            (Arc::new(platformban::NodePlatformBans(Arc::clone(metaman))), platform_quorums),
            |a| a,
        )
    }

    /// [`Net::attach`], with the processor reading the chain through `wrap(access)`: the real-V
    /// tests' seam (S6b). Without the masternode services, the registry has no spork or `ssc`
    /// handler and ChainLocks are off ([`Seams::default`]), no `mnauth` handler, and the masternode
    /// seams stay [`MasternodeSeams::default`], which only this test path keeps.
    #[allow(clippy::too_many_arguments)]
    fn attach_with(
        &mut self,
        chain: &Chain,
        files: Option<Box<dyn BlockFiles>>,
        clock: Arc<dyn Clock>,
        tip: TipMnList,
        masternode: Option<MasternodeParts<'_>>,
        signer: Option<Arc<dyn MnAuthSigner>>,
        mempool: Option<Arc<dyn MempoolHandle>>,
        (platform_bans, platform_quorums): (Arc<dyn PlatformBans>, Arc<dyn PlatformQuorums>),
        wrap: impl FnOnce(Arc<NodeChain>) -> Arc<dyn ChainAccess>,
    ) -> Result<(), InitFailure> {
        let (masternode, mnauth, mut coinjoin, sig_shares) = match masternode {
            Some((sporks, sync, mnauth, cj, shares)) => {
                (Some((sporks, sync)), Some(mnauth), Some(cj), shares)
            }
            None => (None, None, None, None),
        };
        let identity = self.identity.take().expect("attached once");
        let v = chain.handle();
        let access = Arc::new(NodeChain::new(v.clone(), files).with_prune_mode(self.ident.pruned));
        let reads = wrap(Arc::clone(&access));
        let options = self.processor_options();
        let mn = match masternode {
            Some((_, sync)) => masternode_seams(
                &self.role,
                tip.clone(),
                Arc::clone(&sync.sync),
                &self.quorum_nodes,
                signer,
            )?,
            None => MasternodeSeams::default(),
        };
        let shared = Shared::new(identity, options, Arc::clone(&reads), mn);
        let events: Arc<dyn NetEvents> = shared.clone();
        assert!(self.events.0.set(Arc::downgrade(&events)).is_ok(), "attached once");
        if let Some((_, sync)) = masternode {
            assert!(self.events.1.set(Arc::downgrade(&sync.sync)).is_ok(), "attached once");
        }
        self.filters.bind_chain(Arc::clone(&reads));
        let mut download = BlockDownload::with_max_extra_txn(self.max_extra_txn);
        #[cfg(test)]
        {
            self.extra_txn_limit = Some(download.extra_txn().limit());
        }
        // Core: net_processing.cpp:3716, :4959 at v24.0.2
        let (txpool, tx_intake): (Arc<dyn TxPool>, Box<dyn TxIntakeHooks>) = match mempool {
            Some(handle) => {
                let is = self.instantsend.as_ref().map(|parts| parts.tx_removal());
                let intake = Box::new(txpool::NodeTxIntake(Arc::clone(&handle), is));
                let pool = Arc::new(
                    txpool::NodeTxPool::new(handle).with_look_ahead(self.script_caches.clone()),
                );
                download.set_tx_source(Arc::clone(&pool) as _);
                (pool, intake)
            }
            None => (Arc::new(NoTxPool), Box::new(NoTxIntakeHooks)),
        };
        let signing = Arc::new(LateSigning::default());
        let mut seams = Seams {
            signing: Arc::clone(&signing) as _,
            filter_index: Arc::clone(&self.filters) as _,
            block_sync: Box::new(download),
            addr_relay: Box::new(NodeAddressRelay::new(Arc::clone(&reads))),
            platform_bans: Arc::clone(&platform_bans),
            txpool,
            tx_intake,
            evo: Arc::new(evo_serve::NodeQrInfoServe::new(v.clone(), Arc::clone(&access))),
            ..Seams::default()
        };
        if let Some(shares) = &sig_shares {
            seams.sig_shares = Arc::clone(shares) as _;
        }
        if let Some(handle) = self.txindex.take() {
            seams.txindex = Box::new(txindex::NodeTxIndex(handle));
        }
        let mut registry = node_registry(
            Box::new(evo_serve::NodeEvoServe::new(v.clone(), Arc::clone(&access))),
            PlatformBanHandler::new(platform_bans, platform_quorums),
            mnauth,
        );
        registry.register(Box::new(qfcommit::NetQuorumBlockProcessor(Arc::new(
            qfcommit::NodeQfcommit {
                v: v.clone(),
                facade: chain.facade(),
            },
        ))));
        if self.mnxcheck_enabled {
            match mnxcheck::MnXCheck::new(v, &self.core, &shared, reads) {
                Ok((checker, handler)) => {
                    registry.register(Box::new(handler));
                    self.handler_interrupts.push(checker.interrupter());
                    self.mnxcheck = Some(checker);
                }
                Err(e) => tracing::info!("Masternode cross-check is off: {e}"),
            }
        }
        // Core: v24.0.0 src/init.cpp:2198
        if let Some(parts) = self.instantsend.take() {
            seams.islocks = Arc::new(parts.peer_lookup());
            let (handler, worker) = parts.build(&shared);
            registry.register(Box::new(handler));
            self.handler_interrupts.push(worker.interrupter());
            self.is_worker = Some(worker);
        }
        // Core: v24.0.0 src/init.cpp:2201-2224
        for handler in std::mem::take(&mut self.quorum_handlers) {
            registry.register(handler);
        }
        #[cfg(test)]
        {
            use dash_p2p::CommandString as C;
            self.quorum_owners = [C::QGETDATA, C::QDATA, C::QCONTRIB, C::QCOMPLAINT]
                .into_iter()
                .chain([C::QJUSTIFY, C::QPCOMMIT, C::QWATCH])
                .map(|c| (c, registry.owner_core_handler(&c)))
                .collect();
        }
        let mut chainlock_cleanup = None;
        let mut chainlocks = None;
        let mut coinbase = None;
        let mut coinbase_worker = None;
        let mut cj: Option<Built> = None;
        if let Some((sporks, sync)) = masternode {
            registry.register(Box::new(SporkHandler::new(Arc::clone(sporks))));
            if let Some(inputs) = coinjoin.take() {
                let relay_txs = !self.core.config().blocks_only;
                let (objects, built) = inputs.build(
                    v,
                    &tip,
                    &sync.sync,
                    Arc::clone(sporks) as _,
                    &shared,
                    &self.core,
                    relay_txs,
                    chain.signals().clone(),
                );
                // A masternode's server, before SyncManager in handler order; otherwise the
                // wallet manager's `dsq` extension. Core also registers `cj_walletman` as a
                // validation listener; here the first wallet does (`coinjoin::clients`).
                //
                // Lock order: the server's mutex, then peer-manager leaves. Under that mutex the
                // server issues only class-R V reads (`Query`: V24, `GetListForBlock`; Core reads
                // V24 before `cs_coinjoin`, server.cpp:1189-1193). V serves class R in every wait,
                // including C5′'s wait on msghand, which may be blocked on this mutex. No V-side
                // code takes it. No class-C/M command and no mempool await runs under it (W6): a
                // `dsa`/`dsi`/`dss` continues as a `PostRegion` that awaits the pool's test-accept,
                // submit and prioritise and the coin reads with neither the peer region nor the
                // mutex held, then runs the session on those answers under the mutex alone; the
                // tick submits its consumed collaterals after releasing it. The DSTX listener's
                // `TransactionAddedToMempool` reads only the DSTX map, never the server.
                // Core: init.cpp:2228-2233, :2235-2237; registry `CORE_HANDLER_ORDER`
                registry.register(built.role.handler());
                seams.coinjoin = objects;
                cj = Some(built);
            }
            // Core: init.cpp v24.0.2:2269-2274
            if let Some(gov) = &self.governance {
                let fulfilled = &sync.netfulfilled;
                registry.register(Box::new(gov.net_handler(fulfilled, &shared, &sync.net)));
            }
            registry.register(Box::new(SyncStatusHandler::new(Arc::clone(&sync.sync))));
            let params = &self.core.config().params;
            let handler = chainlock_handler(chain, params, sporks, &clock);
            chainlock_cleanup = Some(handler.cleanup());
            chainlocks = Some(handler.clone());
            seams.chainlocks = Box::new(handler.clone());
            let synced = Arc::clone(&sync.sync);
            let route = CoinbaseRoute {
                v: v.clone(),
                gates: coinbase_gates(
                    Box::new(move || synced.is_blockchain_synced()),
                    sporks,
                    params,
                ),
                handler,
                relay: SharedRelay(Arc::clone(&shared)),
            };
            let (worker, post) =
                CoinbaseWorker::spawn(route).map_err(|e| InitFailure::Exception(e.to_string()))?;
            coinbase_worker = Some(worker);
            coinbase = Some((chain.signals().tickets(), post));
            seams.overlay = Arc::new(NodeOverlay {
                sporks: Arc::clone(sporks),
                governance: self.governance.clone(),
                loading: Arc::clone(v.loading()),
            });
        }
        #[cfg(test)]
        if let Some(objects) = self.coinjoin_seam.take() {
            seams.coinjoin = objects;
        }
        #[cfg(test)]
        {
            self.overlay = Some(Arc::clone(&seams.overlay));
        }
        let lp = MessageLoop::new(
            Arc::clone(&self.core),
            Arc::clone(&shared),
            registry,
            seams,
            FastRandom::new(),
        );
        if let Some((_, sync)) = masternode {
            sync.net.bind_requests(lp.logic().requested_objects());
        }
        let listener: Arc<dyn ValidationInterface> = Arc::new(Listener {
            shared: Arc::clone(&shared),
            core: Arc::clone(&self.core),
            chain: access,
            view: v.view_handle(),
            clock,
            wake: Listener::wake_on(&shared.signals().queue),
            coinbase,
        });
        if let Some(worker) = coinbase_worker {
            let weak: std::sync::Weak<dyn ValidationInterface> = Arc::downgrade(&listener);
            chain.set_coinbase_worker(worker, weak);
        }
        let signals = chain.signals().clone();
        signals.register(Arc::clone(&listener));
        // Core: init.cpp:2225-2228
        let sync_listener = masternode.map(|(_, sync)| {
            let l: Arc<dyn ValidationInterface> =
                Arc::new(SyncListener::new(Arc::clone(&sync.sync), v.view_handle()));
            signals.register(Arc::clone(&l));
            l
        });
        // Core: init.cpp:2191-2194; dsnotificationinterface.cpp:55-72 at v24.0.0
        let dstx_listener = cj.as_ref().map(|built| {
            signals.register(Arc::clone(&built.listener));
            Arc::clone(&built.listener)
        });
        // Core: dsnotificationinterface.cpp v24.0.2:55-72
        let governance = match (masternode, &self.governance) {
            (Some((_, sync)), Some(gov)) => {
                let l = gov.listener(v)?;
                #[cfg(test)]
                gov.note(crate::governance::tests::Event::Registered {
                    after_sync: sync_listener.as_ref().is_some_and(|s| signals.is_registered(s)),
                    after_dstx: dstx_listener.as_ref().is_some_and(|d| signals.is_registered(d)),
                });
                signals.register(Arc::clone(&l));
                Some((l, gov.net_handler(&sync.netfulfilled, &shared, &sync.net)))
            }
            _ => None,
        };
        // Core: dsnotificationinterface.cpp:90-92 at v24.0.0
        let list_changed: Arc<dyn ValidationInterface> =
            Arc::new(MnAuthListChanged::new(Arc::clone(&self.core)));
        signals.register(Arc::clone(&list_changed));
        self.attached = Some(Attached {
            tip_mn_list: tip,
            shared,
            signals,
            listener,
            sync_listener,
            dstx_listener,
            governance,
            coinjoin: cj.map(|built| built.role),
            list_changed,
            active: None,
            active_tips: None,
            quorum_tip: None,
            signing,
            sig_shares,
            #[cfg(test)]
            active_finished: None,
            #[cfg(test)]
            active_started: None,
            #[cfg(test)]
            active_masternode: None,
            lp: Some(lp),
            chainlock_cleanup,
            chainlocks,
            sync: masternode.map(|(_, sync)| Arc::clone(&sync.sync)),
        });
        Ok(())
    }

    /// Step 7c on a masternode: the active masternode's listener on V's signals, posting to its
    /// `am1-tip` worker with the EHF handler's, the governance signer's and the DKG's tip duties,
    /// and its startup `Init` for `loadblk` (`Steps::set_masternode_startup`). Without one,
    /// nothing: no listener, no thread.
    ///
    /// # Errors
    ///
    /// The worker thread could not be spawned.
    // Core: init.cpp:2538-2547; active/context.cpp:88-98 at v24.0.0
    #[allow(clippy::too_many_arguments)]
    pub fn attach_active(
        &mut self,
        chain: &Chain,
        active: Option<Arc<ActiveMasternode>>,
        ehf: Option<Arc<dyn active_mn::ActiveDuties>>,
        gov: Option<Arc<dyn active_mn::ActiveDuties>>,
        duties: Option<Arc<dyn active_mn::ActiveDuties>>,
        armed: Arc<std::sync::atomic::AtomicBool>,
        abort: Arc<dyn AbortSink>,
    ) -> Result<Option<Box<dyn MnStartup>>, InitFailure> {
        let Some(active) = active else {
            return Ok(None);
        };
        #[cfg(test)]
        let weak = Arc::downgrade(&active);
        let v = chain.handle();
        let tip = ActiveTip {
            active,
            lists: Box::new(active_mn::node_lists(v.clone())),
            entries: Box::new(v.view_handle()),
            params: Arc::clone(&self.core.config().params),
            local: Box::new(LocalFactsSource::new(
                Arc::clone(&self.core),
                self.rt.handle().clone(),
            )),
            abort,
            ehf,
            gov,
            duties,
        };
        let wiring =
            active_mn::wire(tip, armed).map_err(|e| InitFailure::Exception(e.to_string()))?;
        let at = self.attached.as_mut().expect("attached at step 7c");
        at.signals.register(Arc::clone(&wiring.listener));
        at.active_tips = Some(wiring.tips);
        at.active = Some((wiring.listener, wiring.worker));
        #[cfg(test)]
        {
            at.active_finished = Some(wiring.finished);
            at.active_started = Some(wiring.started);
            at.active_masternode = Some(weak);
        }
        Ok(Some(wiring.startup))
    }

    /// The active masternode's listener, once one is attached.
    pub(crate) fn active_tips(&self) -> Option<Weak<active_mn::ActiveTipListener>> {
        self.attached.as_ref()?.active_tips.clone()
    }

    /// Step 7c: `quorums_watch`, read where Core reads it, for step 12's `mncon` decision and the
    /// registry's `IsWatching()`, which decides `qwatch` after the handshake.
    // Core: v24.0.0 src/init.cpp:2153, :2617-2619; net_processing.cpp:4246-4249
    pub fn set_quorums_watch(&mut self, watch: bool) {
        self.role = self.role.watching(watch);
        self.quorum_nodes.set_watching(watch);
    }

    /// Step 7c, before [`Net::attach`]: `NetQuorum` and the observer's `NetDKG` for the registry,
    /// which takes them before the CoinJoin server and `SyncManager`, in Core's handler order.
    pub fn set_quorum_handlers(&mut self, handlers: Vec<Box<dyn dashd_p2p::NetHandler>>) {
        self.quorum_handlers = handlers;
    }

    /// With `-txindex`, a transaction's `AlreadyHave` asks the index: its handle exists from
    /// the index's registration, before step 7c's [`Net::attach`] takes it.
    // Core: v24.0.2 src/net_processing.cpp:2410-2413
    pub fn set_txindex(&mut self, handle: crate::indexes::TxIndexHandle) {
        self.txindex = Some(handle);
    }

    /// Before [`Net::attach`]: without them, no queued transaction is looked at ahead.
    pub(crate) fn set_script_caches(&mut self, caches: Arc<ScriptCaches>) {
        self.script_caches = Some(caches);
    }

    /// Step 7c, before [`Net::attach`]: governance, whose `NetGovernance` the attach registers
    /// before `SyncManager` and whose listener it registers after SP1's mnsync listener.
    pub fn set_governance(&mut self, governance: Arc<NodeGovernance>) {
        self.governance = Some(governance);
    }

    /// `NetGovernance::Schedule` at step 10a, with the masternode services and valid governance.
    pub fn schedule_governance(&self, scheduler: &Scheduler) {
        let at = self.attached.as_ref().and_then(|a| a.governance.as_ref());
        if let (Some((_, handler)), Some(governance)) = (at, &self.governance) {
            governance.schedule(handler, scheduler);
        }
    }

    /// Step 7c, before [`Net::attach`]: `NetInstantSend`'s parts, which the attach builds over the
    /// processor and registers first of Core's handlers.
    pub fn set_instantsend(&mut self, parts: net_instantsend::IsNetParts) {
        self.instantsend = Some(parts);
    }

    /// `StartHandlers`' `NetInstantSend::Start` at step 10a: the `isman` worker, reporting a
    /// fault through `latch` and `abort`. Nothing without the attach's `NetInstantSend`.
    ///
    /// # Errors
    ///
    /// The thread could not be spawned.
    // Core: v24.0.0 src/init.cpp:2360; src/net_processing.cpp:1707-1712
    pub fn start_instantsend(
        &mut self,
        latch: GlobalFailStop,
        abort: Arc<dyn AbortSink>,
    ) -> Result<(), InitFailure> {
        self.is_worker.as_mut().map_or(Ok(()), |worker| {
            worker.start(latch, abort).map_err(|e| InitFailure::Exception(e.to_string()))
        })
    }

    /// `StopHandlers`' `NetInstantSend::Stop`: joins `isman`, interrupting it first.
    // Core: v24.0.0 src/init.cpp:337; src/net_processing.cpp:1714-1722
    pub fn stop_instantsend(&mut self) {
        drop(self.is_worker.take());
    }

    /// Step 7c, before [`Net::attach`]: builds mnxcheck (`-mnxcheck`) with the processor.
    pub fn enable_mnxcheck(&mut self) {
        self.mnxcheck_enabled = true;
    }

    /// Starts mnxcheck where [`Net::attach`] built it, reporting a fault through `latch` and
    /// `abort`.
    ///
    /// # Errors
    ///
    /// The thread could not be spawned.
    pub fn start_mnxcheck(
        &mut self,
        latch: GlobalFailStop,
        abort: Arc<dyn AbortSink>,
    ) -> Result<(), InitFailure> {
        self.mnxcheck.as_mut().map_or(Ok(()), |checker| {
            checker.start(latch, abort).map_err(|e| InitFailure::Exception(e.to_string()))
        })
    }

    #[cfg(test)]
    pub(crate) fn mnxcheck(&self) -> Option<&mnxcheck::MnXCheck> {
        self.mnxcheck.as_ref()
    }

    /// A handler's `Interrupt` for [`Net::interrupt`] to run where Core's
    /// `PeerManager::InterruptHandlers` does, after Tor control's.
    pub fn on_interrupt_handlers(&mut self, interrupt: Arc<dyn Fn() + Send + Sync>) {
        self.handler_interrupts.push(interrupt);
    }

    /// The quorum commands' owners as [`Net::attach`] registered them.
    #[cfg(test)]
    pub(crate) fn quorum_owners(
        &self,
    ) -> &[(dash_p2p::CommandString, Option<dashd_p2p::processing::registry::CoreHandler>)] {
        &self.quorum_owners
    }

    /// Step 7c, after [`Net::attach`]: `NetQuorum`'s tip listener on V's signals.
    pub fn attach_quorum_tip(
        &mut self,
        worker: Arc<dashd_quorums::tip::TipWorker>,
        handle: std::thread::JoinHandle<()>,
    ) {
        let at = self.attached.as_mut().expect("attached at step 7c");
        let listener: Arc<dyn ValidationInterface> = Arc::clone(&worker) as _;
        at.signals.register(Arc::clone(&listener));
        at.quorum_tip = Some((listener, worker, handle));
    }

    /// Step 12: the binds (`bind_options`), `Discover` when binding on any address, the
    /// `-whitelist` check, then `threadMessageHandler` and `CConnman::Start`: the listeners when
    /// `-listen`, then the dial threads; then Tor control with `-listenonion`. The dial threads'
    /// policy carries the masternode loop's inputs, among them `metaman` (Core's `mn_metaman`
    /// argument to `Start`). `ui` shows Core's init warnings and a failed bind's message box. A
    /// panic that stops `msghand` reaches `abort` (Core's `TraceThread` terminates dashd; D113).
    ///
    /// # Errors
    ///
    /// Core's init errors for the binds, `-listenonion` and `-whitelist`, and `BindListenPort`'s;
    /// a thread that cannot be spawned.
    // Core: init.cpp:2623-2767, net.cpp:4013-4142
    pub fn start(
        &mut self,
        args: &ArgsManager,
        ui: &Ui,
        abort: Arc<dyn AbortSink>,
        metaman: &Arc<MasternodeMetaMan>,
    ) -> Result<(), InitFailure> {
        #[cfg(test)]
        {
            use dashd_p2p::processing::seams::BlockFilterIndex as _;
            self.filters_at_start = Some(self.filters.available());
        }
        // Core: init.cpp:2617-2618
        self.map_port = MapPort::start(
            self.rt.handle(),
            Arc::clone(&self.core),
            MapPortOptions {
                upnp: args.get_bool_arg("-upnp", DEFAULT_UPNP)?,
                natpmp: args.get_bool_arg("-natpmp", DEFAULT_NATPMP)?,
                description: format!("{} {}", crate::PACKAGE_NAME, crate::FULL_VERSION),
                gateway: Arc::new(crate::host::default_gateway),
            },
        );
        let (binds, onion_service_target) =
            bind_options(args, &self.core.config().params, &|w| ui.init_warning(w))?;
        if binds.bind_on_any {
            // Only every address of the machine when listening on any address.
            self.core.discover(&crate::host::interface_addrs());
        }
        whitelist(args, self.core.is_reachable(Network::Cjdns))?;
        // Core: init.cpp:2724-2736
        let cfg = self.core.config();
        if cfg.connect.as_ref().is_some_and(|c| !c.is_empty()) && !cfg.seed_nodes.is_empty() {
            tracing::info!("-seednode is ignored when -connect is used");
        }
        if args.is_arg_set("-connect")
            && args.is_arg_set("-dnsseed")
            && args.get_bool_arg("-dnsseed", DEFAULT_DNSSEED)?
            && args.is_arg_set("-proxy")
        {
            tracing::info!("-dnsseed is ignored when -connect is used and -proxy is specified");
        }
        // Without `-i2psam` I2P is unreachable.
        // Core: init.cpp:2742-2756
        if let Some(sam) = self.i2psam_proxy(args)? {
            // A valid address, so `SetProxy` cannot fail.
            let _ = self.core.set_proxy(Network::I2p, sam);
        } else {
            if args.is_arg_set("-onlynet") && self.core.is_reachable(Network::I2p) {
                return Err(InitFailure::Error(
                    "Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided"
                        .into(),
                ));
            }
            self.core.set_reachable(Network::I2p, false);
        }
        let at = self.attached.as_mut().expect("attached at step 7c");
        let dial = node_dial_policy(
            at.shared.dial_policy(),
            &at.tip_mn_list,
            at.sync.as_ref(),
            &self.quorum_nodes,
            metaman,
        );
        let refuse = match &at.sync {
            Some(sync) => refuse_unsynced(&self.role, sync),
            None => {
                assert!(!self.role.active(), "a masternode attaches its sync");
                ConnManOptions::default().refuse_unsynced
            }
        };
        let wallet = crate::init::wallet::enabled(args, self.core.config().params.network)?;
        let on_panic = Box::new(move || {
            abort.abort_node("The message handler thread panicked", None);
        });
        let (attached, peerman) = (&mut self.attached, &mut self.peerman);
        let cm = ConnMan::start_with(
            Arc::clone(&self.core),
            self.rt.handle().clone(),
            dial,
            ConnManOptions {
                binds,
                i2p_accept: i2p::key_file(args)?,
                package_name: crate::PACKAGE_NAME,
                refuse_unsynced: refuse,
                masternode_connections: masternode_connections(&self.role, wallet),
                ..ConnManOptions::default()
            },
            || {
                // Taken only now: a failed bind leaves it for `stop`.
                let lp = attached.as_mut().and_then(|at| at.lp.take()).expect("started once");
                *peerman = Some(PeerManager::try_spawn(lp, on_panic)?);
                Ok(())
            },
        )
        .map_err(|e| match e {
            // `Bind`'s message box (`BF_REPORT_ERROR`), then `Start`'s.
            // Core: net.cpp:3960-3963, :4028-4035
            StartError::Bind(e) => {
                ui.init_error(&e.reported);
                InitFailure::Error(e.to_string())
            }
            // `std::thread`'s `system_error`, which `AppInit` catches as an exception.
            StartError::Thread(e) => InitFailure::Exception(e.to_string()),
            e => InitFailure::Exception(e.to_string()),
        })?;
        // The optional default onion bind may have failed to bind.
        let tor_target = onion_service_target.map(|t| cm.has_onion_bind(&t).then_some(t));
        // Stored first, so `stop` joins it if the Tor start fails.
        self.connman = Some(Arc::new(cm));
        // Core: init.cpp:2761-2767
        if let Some(target) = tor_target {
            let rt = self.rt.handle().clone();
            self.tor = Some(tor::start(&rt, &self.core, args, ui.logger(), target)?);
        }
        Ok(())
    }

    /// The connection manager, from step 12.
    pub fn connman(&self) -> Option<&Arc<ConnMan>> {
        self.connman.as_ref()
    }

    /// `AddExtraHandler(NetSigning)`'s recovered-signature half, after the processor exists.
    // Core: v24.0.2 src/init.cpp:2202; src/net_processing.cpp:1691-1697
    pub fn add_signing(&self, seam: Arc<dyn SigningSeam>) {
        self.attached.as_ref().expect("attached at step 7c").signing.bind(seam);
    }

    #[cfg(test)]
    pub(crate) fn signing(&self) -> Option<&Arc<LateSigning>> {
        self.attached.as_ref().map(|a| &a.signing)
    }

    /// `AddExtraHandler(NetSigning)`'s share manager, on an active masternode.
    // Core: v24.0.2 src/init.cpp:2202
    pub fn add_sig_shares(&self, seam: Arc<dyn SigSharesSeam>) {
        let attached = self.attached.as_ref().expect("attached at step 7c");
        attached.sig_shares.as_ref().expect("an active masternode's slot").bind(seam);
    }

    #[cfg(test)]
    pub(crate) fn sig_shares(&self) -> Option<&Arc<LateSigShares>> {
        self.attached.as_ref().and_then(|a| a.sig_shares.as_ref())
    }

    /// The processor's shared half, from step 7c.
    pub fn shared(&self) -> Option<&Arc<Shared>> {
        self.attached.as_ref().map(|a| &a.shared)
    }

    /// The published masternode list, from step 7c.
    pub fn tip_mn_list(&self) -> Option<&TipMnList> {
        self.attached.as_ref().map(|a| &a.tip_mn_list)
    }

    /// The ChainLock handler's `Cleanup` of the seen-CLSIG map, from step 7c with the masternode
    /// services.
    pub fn chainlock_cleanup(&self) -> Option<SeenChainLocksCleanup> {
        self.attached.as_ref().and_then(|a| a.chainlock_cleanup.clone())
    }

    /// The ChainLock handler, when the masternode services are on.
    pub(crate) fn chainlocks(&self) -> Option<SharedHandler> {
        self.attached.as_ref().and_then(|a| a.chainlocks.clone())
    }

    /// The CoinJoin role's 1 s tasks for step 10a; none without the masternode services.
    pub fn coinjoin_ticks(&self) -> Ticks {
        let role = self.attached.as_ref().and_then(|a| a.coinjoin.as_ref());
        role.map_or_else(Ticks::default, |role| role.ticks(&self.core))
    }

    /// The node's quorum-node and relay-member registry, from step 6.
    pub fn quorum_nodes(&self) -> &Arc<QuorumNodes> {
        &self.quorum_nodes
    }

    /// The network core.
    pub fn core(&self) -> &Arc<NetCore> {
        &self.core
    }

    /// A handle to the network's tokio runtime, for synchronous RPC connects (`masternode connect`).
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.rt.handle().clone()
    }

    /// The role step 6 read.
    pub fn role(&self) -> MasternodeRole {
        self.role
    }

    /// Core's `CConnman::Interrupt`: message processing (`flagInterruptMsgProc`) first, then the
    /// network, the dial loops and new connections.
    // Core: init.cpp:289-295, net.cpp:4144-4166 CConnman::Interrupt
    pub fn interrupt(&self) {
        // Core: init.cpp:290 InterruptTorControl, before the network's.
        if let Some(tor) = &self.tor
            && !self.tor_interrupted.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            tor.interrupt();
        }
        // Core: v24.0.0 src/init.cpp:291-293 PeerManager::InterruptHandlers
        for interrupt in &self.handler_interrupts {
            interrupt();
        }
        if let Some(at) = &self.attached {
            at.shared.interrupt();
        }
        match &self.connman {
            Some(cm) => cm.interrupt(),
            None => self.core.interrupt(),
        }
        // Core: init.cpp:293
        if let Some(map_port) = &self.map_port {
            map_port.interrupt();
        }
    }

    /// The basic filter index has opened; the compact-filter handlers serve from `reader`
    /// until [`Net::detach_filters`] or [`Net::stop`]. Core opens it before step 12 starts the
    /// connection manager, so no peer finds `NODE_COMPACT_FILTERS` unserved.
    // Core: init.cpp:2306, :2757 at v24.0.0
    pub fn attach_filters(&self, reader: Arc<dyn FilterIndexReader>) {
        self.filters.attach(reader);
    }

    /// The compact-filter handlers find no index.
    pub fn detach_filters(&self) {
        self.filters.detach();
    }

    /// The `CDSNotificationInterface` listeners kept past [`Net::stop`], once.
    pub fn take_ds_listeners(&mut self) -> Option<DsListeners> {
        self.ds_listeners.take()
    }

    /// `Shutdown`'s network part, once: unregister the listener and close P3's queue, then
    /// Core's `CConnman::Stop` in its two halves. `StopThreads` joins `msghand` first, then the
    /// dial threads and accept loops. The processor's handlers stop after the join, on the loop
    /// that owns them (Core's `InterruptHandlers` and `StopHandlers` run before it, with
    /// msghand still running; no installed handler waits, D112). `StopNodes`
    /// (`NetCore::shutdown`) then dumps `peers.dat` and the anchors if `Start` ran, deletes the
    /// peers, and dumps the ban list, as `~BanMan` does whether or not it ran. Each part runs only
    /// for what init built (ND1-D27). Last, after Tor control, it drops what it holds of the
    /// processor and its handlers, as `node.peerman.reset()` does; the signing runtime's handles
    /// go with it at `node.llmq_ctx.reset()`.
    // Core: init.cpp:337, :347-348, net.cpp:4168-4210 CConnman::StopThreads, CConnman::StopNodes
    pub fn stop(&mut self) {
        if std::mem::replace(&mut self.stopped, true) {
            return;
        }
        if let Some(at) = &mut self.attached {
            at.signals.unregister(&at.listener);
            // Kept until `ChainSteps::shutdown` unregisters them after the first flush.
            let gov = at.governance.as_ref().map(|(l, _)| Arc::clone(l));
            let ds = [at.sync_listener.clone(), gov, at.dstx_listener.clone()];
            self.ds_listeners = Some(DsListeners(at.signals.clone(), ds));
            at.signals.unregister(&at.list_changed);
            // The worker ends once the listener's sender is gone.
            if let Some((l, worker)) = at.active.take() {
                at.signals.unregister(&l);
                drop(l);
                let _ = worker.join();
            }
            if let Some((l, worker, thread)) = at.quorum_tip.take() {
                at.signals.unregister(&l);
                worker.close();
                let _ = thread.join();
            }
            at.shared.signals().queue.close();
        }
        self.interrupt();
        // Interrupted above; it holds the processor, and V still answers its last read.
        self.mnxcheck = None;
        // Core: init.cpp:343 StopMapPort, before the peer manager and `CConnman::Stop`.
        if let Some(map_port) = self.map_port.take() {
            self.rt.block_on(map_port.stop());
        }
        // StopThreads.
        if let Some(cm) = &self.connman {
            cm.stop_i2p_accept();
        }
        if let Some(pm) = self.peerman.take() {
            pm.stop();
        }
        if let Some(mut lp) = self.attached.as_mut().and_then(|at| at.lp.take()) {
            lp.stop_handlers();
        }
        if let Some(cm) = &self.connman {
            cm.stop_threads();
        }
        // Core: init.cpp:441-442, after the peer manager's reset at :365
        self.filters.detach();
        // StopNodes.
        self.rt.block_on(self.core.shutdown());
        self.connman = None;
        // Core: init.cpp:352 StopTorControl, after `CConnman::Stop`.
        if let Some(tor) = self.tor.take() {
            self.rt.block_on(tor.stop());
        }
        #[cfg(test)]
        {
            self.stopped_parts = Some(Parts {
                attached: false,
                ..self.parts()
            });
        }
        // Core: v24.0.0 src/init.cpp:365, :462
        self.attached = None;
        self.quorum_handlers.clear();
        self.handler_interrupts.clear();
    }

    /// Step 7c's CoinJoin role, with the masternode services.
    pub(crate) fn coinjoin_role(&self) -> Option<&Role> {
        self.attached.as_ref()?.coinjoin.as_ref()
    }
}

/// `CDSNotificationInterface` listeners unregistered on drop at Core's `init.cpp:405-408`.
pub struct DsListeners(ValidationSignals, [Option<Arc<dyn ValidationInterface>>; 3]);

impl Drop for DsListeners {
    fn drop(&mut self) {
        for l in self.1.iter().flatten() {
            self.0.unregister(l);
        }
    }
}

/// What [`Net::stop`] has left to take down, for the shutdown tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Parts {
    /// Step 7c's processor and listener exist.
    pub attached: bool,
    /// `msghand` runs.
    pub msghand: bool,
    /// The connection manager's threads run.
    pub connman: bool,
    /// V's signals hold the listener.
    pub registered: bool,
    /// V's signals hold SP1's `mn_sync` listener.
    pub sync_registered: bool,
    /// V's signals hold the DSTX listener.
    pub dstx_registered: bool,
    /// V's signals hold the `CMNAuth` list-change listener.
    pub list_changed_registered: bool,
    /// V's signals hold the active masternode's listener.
    pub active_registered: bool,
    pub stopped: bool,
}

#[cfg(test)]
impl Net {
    pub(crate) fn parts(&self) -> Parts {
        if let (None, Some(parts)) = (&self.attached, self.stopped_parts) {
            return parts;
        }
        let at = self.attached.as_ref();
        let on =
            |l: &Arc<dyn ValidationInterface>| at.is_some_and(|at| at.signals.is_registered(l));
        Parts {
            attached: at.is_some(),
            msghand: self.peerman.is_some(),
            connman: self.connman.is_some(),
            registered: at.is_some_and(|at| on(&at.listener)),
            sync_registered: at.and_then(|at| at.sync_listener.as_ref()).is_some_and(on),
            dstx_registered: at.and_then(|at| at.dstx_listener.as_ref()).is_some_and(on),
            list_changed_registered: at.is_some_and(|at| on(&at.list_changed)),
            active_registered: at.and_then(|at| at.active.as_ref()).is_some_and(|(l, _)| on(l)),
            stopped: self.stopped,
        }
    }

    /// The processor's overlay.
    pub(crate) fn overlay(&self) -> Option<&Arc<dyn OverlayState>> {
        self.overlay.as_ref()
    }

    /// Step 7c's `NetGovernance`, with the masternode services.
    pub(crate) fn governance_handler(&self) -> Option<&NetGovernance<ChainExec>> {
        self.attached.as_ref()?.governance.as_ref().map(|(_, h)| h)
    }

    /// `mn_sync`, with the masternode services.
    pub(crate) fn mn_sync(&self) -> Option<&Arc<MasternodeSync>> {
        self.attached.as_ref()?.sync.as_ref()
    }

    /// The `am1-tip` worker's exit, once one was spawned.
    pub(crate) fn active_worker_exit(&self) -> Option<Arc<active_mn::WorkerExit>> {
        self.attached.as_ref()?.active_finished.clone()
    }

    /// Whether the active masternode's startup `Init` has run; `None` without one.
    #[cfg(test)]
    pub(crate) fn active_started(&self) -> Option<bool> {
        let started = self.attached.as_ref()?.active_started.as_ref()?;
        Some(started.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// How many holders share the active masternode `attach_active` was given; `None` without one.
    #[cfg(test)]
    pub(crate) fn active_masternode_holders(&self) -> Option<usize> {
        Some(self.attached.as_ref()?.active_masternode.as_ref()?.strong_count())
    }

    /// Reads whether the sync, governance and DSTX listeners are currently registered on V's
    /// signals, even after `Net` has dropped.
    pub(crate) fn ds_listener_probe(&self) -> Option<impl Fn() -> [bool; 3] + use<>> {
        let at = self.attached.as_ref()?;
        let signals = at.signals.clone();
        let ls = [
            at.sync_listener.clone(),
            at.governance.as_ref().map(|(l, _)| Arc::clone(l)),
            at.dstx_listener.clone(),
        ];
        Some(move || ls.each_ref().map(|l| l.as_ref().is_some_and(|l| signals.is_registered(l))))
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop();
    }
}

/// `AlreadyHave`'s manager state for rdashd (P5a D20). Governance is had while governance is not
/// valid or mnsync's blockchain is not synced, Core's `NetGovernance::AlreadyHave`; with
/// `-disablegovernance` it is always had.
/// InstantSend is Core's `IsInstantSendEnabled`: `SPORK_2` read live, and neither `fReindex` nor
/// `fImporting` set, read live from V's loading flags, which the `isdlock` inv's blocks-only
/// disconnect (np:4561-4570) reads through `AlreadyHave` during an import too.
struct NodeOverlay {
    sporks: Arc<SporkManager>,
    /// GV1b's governance; without it, Core's manager with nothing loaded.
    governance: Option<Arc<NodeGovernance>>,
    loading: Arc<LoadingFlags>,
}

impl OverlayState for NodeOverlay {
    /// `IsValid() && IsBlockchainSynced()`, governance's own seam: false while the store is
    /// unloaded, a failed write at start included.
    // Core: governance/net_governance.cpp v24.0.2:273-282; governance/governance.cpp
    // v24.0.2:629
    fn governance_ready(&self) -> bool {
        self.governance.as_ref().is_some_and(|g| g.ready())
    }

    // Core: instantsend/instantsend.cpp:513-515 at v24.0.0
    fn instantsend_enabled(&self) -> bool {
        !self.loading.any() && self.sporks.instantsend_enabled()
    }
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network as CoreNetwork, Release};

    use super::*;
    use crate::init::test_args;

    /// Core's `IsInstantSendEnabled` (OD-CH5-61): `SPORK_2`, and neither `fReindex` nor
    /// `fImporting`, read live from V's loading flags. Off from V's start under a reindex (the
    /// argument or a stored flag), through an import, and on again once both are clear: then a
    /// block-relay peer's `isdlock` inv is the protocol violation `sim_m2` disconnects for. Each
    /// state is also driven through the peer logic's `AlreadyHave` with this overlay: the inv is
    /// skipped while a reindex or an import runs, and disconnects the peer once both are clear.
    // Core: instantsend/instantsend.cpp:354-356, :513-515; net_processing.cpp:4561-4572 at
    // v24.0.0
    #[cfg(feature = "test-support")]
    #[test]
    fn instantsend_is_off_while_a_reindex_or_an_import_runs() {
        use dash_evo::spork::SporkId;
        use dashd_chainstate::chain::{ChainCommand, RecordingAbort};

        let p = crate::chain::tests::regtest();
        let clock = crate::chain::tests::clock_at(&p);
        let abort = Arc::new(RecordingAbort::default());
        let parts = crate::chain::tests::reindexing(&p, &clock, &abort);
        let mut chain = crate::chain::Chain::start(parts).expect("V starts");
        let v = chain.handle().clone();
        let overlay = overlay_on(&p, clock, v.loading());
        let set = |importing, reindex| {
            let _ = v.send(ChainCommand::SetLoading {
                importing,
                reindex,
            });
            let loading = v.loading();
            let want =
                (importing.unwrap_or(loading.importing()), reindex.unwrap_or(loading.reindex()));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while (loading.importing(), loading.reindex()) != want {
                assert!(std::time::Instant::now() < deadline, "V applies SetLoading");
                std::thread::yield_now();
            }
            overlay.instantsend_enabled()
        };
        let disconnects = || isdlock_inv_disconnects(&overlay);
        assert!(overlay.sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).is_some());
        assert!(!overlay.instantsend_enabled(), "fReindex from V's start");
        assert!(!disconnects(), "skipped under the reindex");
        assert!(!set(Some(true), None), "importing too");
        assert!(!set(None, Some(false)), "importing alone");
        assert!(!disconnects(), "skipped during the import");
        assert!(set(Some(false), None), "both clear: SPORK_2 decides");
        assert!(disconnects(), "the protocol violation");
        assert!(!set(None, Some(true)), "a reindex alone");
        assert!(set(None, Some(false)));
        chain.stop();
        chain.flush_background_callbacks();
        assert!(abort.messages().is_empty());
    }

    /// The node's overlay on regtest over V's `loading` flags, its sporks under the test key.
    #[cfg(feature = "test-support")]
    fn overlay_on(
        p: &ChainSetup,
        clock: Arc<dyn dash_clock::Clock>,
        loading: &Arc<LoadingFlags>,
    ) -> NodeOverlay {
        use crate::sut::tests::SPORK_KEY;
        NodeOverlay {
            sporks: crate::sporks::spork_manager(&test_args(&[SPORK_KEY]), p, clock)
                .expect("sporks"),
            governance: None,
            loading: Arc::clone(loading),
        }
    }

    /// A block-relay peer's `isdlock` inv through `AlreadyHave`, on a node with `overlay`'s
    /// state: whether the peer is disconnected.
    #[cfg(feature = "test-support")]
    fn isdlock_inv_disconnects(overlay: &NodeOverlay) -> bool {
        use dash_p2p::conn::{ConnectionType, Permissions};
        use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
        use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim};
        const MSG_ISDLOCK: u32 = 31;
        let node_overlay = NodeOverlay {
            sporks: Arc::clone(&overlay.sporks),
            governance: overlay.governance.clone(),
            loading: Arc::clone(&overlay.loading),
        };
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        let id = local_identity(&params, &IdentityOptions::new()).unwrap();
        let seams = dashd_p2p::Seams {
            overlay: Arc::new(node_overlay),
            ..dashd_p2p::Seams::default()
        };
        let opts = dashd_p2p::ProcessorOptions::default();
        let mut sim = Sim::with(params, id, opts, dashd_p2p::Registry::new(), seams, |_| {});
        let peer = sim.connect(1, ConnectionType::BlockRelay, Permissions::NONE);
        sim.handshake(&peer, PeerVersionMsg::v24(SIM_START));
        // One entry: its CompactSize count, its type and its hash.
        let mut inv = vec![1];
        inv.extend_from_slice(&MSG_ISDLOCK.to_le_bytes());
        inv.extend_from_slice(&[1; 32]);
        sim.admitted(&peer, "inv", inv).unwrap();
        peer.handle.disconnect_requested()
    }

    /// InstantSend is off for a `-loadblock` import with no reindex (OD-CH5-61): `fImporting` is
    /// set for the whole `loadblk` thread, so while file `b` is still being opened the overlay
    /// reads it off and a block-relay peer's `isdlock` inv is skipped; once the thread has run
    /// startup's ABC and cleared `fImporting`, `SPORK_2` decides and the inv disconnects.
    // Core: instantsend/instantsend.cpp:354-356, :513-515; node/blockstorage.cpp:898, :963;
    // net_processing.cpp:4581-4589 at v24.0.0
    #[cfg(feature = "test-support")]
    #[test]
    fn instantsend_is_off_while_loadblock_files_are_imported() {
        use std::sync::mpsc;

        use dash_evo::spork::SporkId;
        use dashd_chainstate::chain::{
            LocalShutdown, MemBlockFiles, RecordingAbort, genesis_block,
        };

        use crate::chain::tests::{External, MemLoadblock};
        let p = crate::chain::tests::regtest();
        let clock = crate::chain::tests::clock_at(&p);
        let abort = Arc::new(RecordingAbort::default());
        let parts =
            crate::chain::tests::fresh(&p, &clock, &abort, Box::new(MemBlockFiles::default()));
        let mut chain = crate::chain::Chain::start(parts).expect("V starts");
        crate::chain::tests::attach(&mut chain);
        let v = chain.handle().clone();
        let overlay = overlay_on(&p, clock, v.loading());
        assert!(overlay.sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).is_some());
        let (asked, gate) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let genesis = genesis_block(&p);
        let files = MemLoadblock::new(
            vec![],
            [
                ("a", External::Bytes(crate::chain::tests::records(&p, &[&genesis]))),
                ("b", External::Gated(asked, released)),
            ],
        );
        let shutdown = Arc::new(LocalShutdown::default());
        let scan = crate::chain::tests::loadblock_scan(&p, Box::new(files), shutdown, &["a", "b"]);
        chain.import(None, scan).expect("the loadblk thread");
        gate.recv().expect("b asked");
        let enabled = overlay.instantsend_enabled();
        let reindex = v.loading().reindex();
        let disconnects = isdlock_inv_disconnects(&overlay);
        release.send(Vec::new()).expect("the import");
        assert!(chain.join_import(), "the loadblk thread");
        assert!(!enabled, "fImporting during the import");
        assert!(!reindex, "no reindex");
        assert!(!disconnects, "skipped during the import");
        assert!(overlay.instantsend_enabled(), "fImporting cleared: SPORK_2 decides");
        assert!(isdlock_inv_disconnects(&overlay), "the protocol violation");
        chain.stop();
        chain.flush_background_callbacks();
        assert!(abort.messages().is_empty());
    }

    /// `GetListenPort`: the first `-bind` with a port (not an onion bind, which `Lookup` refuses
    /// whole), else the first `-whitebind` without `noban`, else `-port`, else regtest's 19899.
    // Core: net.cpp:150-174
    #[test]
    fn listen_port_is_cores_get_listen_port() {
        let params = ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap();
        let port = |argv: &[&str]| listen_port(&test_args(argv), &params).unwrap();
        assert_eq!(port(&[]), params.default_port);
        assert_eq!(port(&["-port=5"]), 5);
        assert_eq!(port(&["-port=5", "-bind=127.0.0.1", "-bind=127.0.0.1:7"]), 7);
        assert_eq!(port(&["-port=5", "-bind=127.0.0.1:7=onion"]), 5);
        let whitebinds = ["-whitebind=noban@127.0.0.1:8", "-whitebind=relay@127.0.0.1:9"];
        assert_eq!(port(&whitebinds), 9);
        assert_eq!(port(&["-port=5", whitebinds[0]]), 5);
        assert_eq!(port(&["-bind=127.0.0.1:7", whitebinds[1]]), 7);
    }

    /// The default onion bind is added without an `=onion` bind unless `-bind` is given and
    /// `-listenonion` is off; it is optional unless `-listenonion=1` was given. `-bind` with
    /// `-listenonion` and no `=onion` bind is no longer an error; a wildcard `=onion` bind with
    /// `-listenonion` still is. The onion service's target is the first onion bind.
    // Core: init.cpp:2681-2700
    #[test]
    fn bind_options_onion_rules() {
        let params = ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap();
        let warnings = std::cell::RefCell::new(Vec::new());
        let default = Service::new(
            NetAddr::ipv4([127, 0, 0, 1]),
            test_args(&[]).base_params().onion_service_target_port(),
        );
        let binds = |argv: &[&str]| {
            let args = test_args(argv);
            let (opts, target) =
                bind_options(&args, &params, &|w| warnings.borrow_mut().push(w.to_owned()))?;
            let onion: Vec<_> = opts
                .onion_binds
                .iter()
                .map(|b| {
                    if *b == default {
                        "default".into()
                    } else {
                        b.to_string()
                    }
                })
                .collect();
            Ok::<_, InitFailure>((onion, opts.onion_bind_optional, target.map(|t| t.to_string())))
        };
        let at_default = || Some(default.to_string());
        assert_eq!(binds(&[]).unwrap(), (vec!["default".into()], true, at_default()));
        assert_eq!(
            binds(&["-bind=127.0.0.1"]).unwrap(),
            (vec!["default".into()], true, at_default())
        );
        assert_eq!(binds(&["-bind=127.0.0.1", "-listenonion=0"]).unwrap(), (vec![], false, None));
        assert_eq!(binds(&["-listenonion=0"]).unwrap(), (vec!["default".into()], true, None));
        assert_eq!(
            binds(&["-bind=127.0.0.1", "-listenonion=1"]).unwrap(),
            (vec!["default".into()], false, at_default())
        );
        assert_eq!(
            binds(&["-bind=127.0.0.1:7=onion"]).unwrap(),
            (vec!["127.0.0.1:7".into()], false, Some("127.0.0.1:7".into()))
        );
        let wildcard = binds(&["-bind=0.0.0.0:7=onion"]).unwrap_err();
        assert!(
            matches!(&wildcard, InitFailure::Error(e) if e.starts_with("The automatic Tor onion service cannot use a wildcard onion bind")),
            "{wildcard:?}"
        );
        assert!(binds(&["-bind=0.0.0.0:7=onion", "-listenonion=0"]).is_ok());
        assert!(warnings.borrow().is_empty());
        let two = binds(&["-bind=127.0.0.1:7=onion", "-bind=127.0.0.1:8=onion"]).unwrap();
        assert_eq!(two.2.as_deref(), Some("127.0.0.1:7"));
        assert_eq!(
            *warnings.borrow(),
            [
                "More than one onion bind address is provided. Using 127.0.0.1:7 for the automatically created Tor onion service."
            ]
        );
    }

    /// `-listenonion=1` makes the default onion bind required when it is set in dash.conf too,
    /// at the top or in the network's section; another network's section does not apply.
    // Core: init.cpp:2681-2685, util/system.cpp:432-435 IsArgSet
    #[test]
    fn a_listenonion_in_dash_conf_makes_the_default_onion_bind_required() {
        let params = ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap();
        for (conf, optional) in [
            ("listenonion=1\n", false),
            ("[regtest]\nlistenonion=1\n", false),
            ("[main]\nlistenonion=1\n", true),
        ] {
            let args = crate::init::test_args_with_conf(&["-bind=127.0.0.1"], Some(conf));
            let (opts, target) = bind_options(&args, &params, &|_| {}).unwrap();
            assert_eq!(opts.onion_binds.len(), 1, "{conf:?}");
            assert_eq!(opts.onion_bind_optional, optional, "{conf:?}");
            assert_eq!(target.as_ref(), opts.onion_binds.first(), "{conf:?}");
        }
    }

    /// [`net_config`] on regtest with `argv` and 125 connections.
    fn regtest_net_config(argv: &[&str]) -> NetConfig {
        let args = test_args(argv);
        let data_dir = args.get_data_dir_net().unwrap();
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        let setup = amb::net_setup(125);
        net_config(&args, &params, &setup, &MasternodeRole::default(), &data_dir).unwrap().0
    }

    /// `-pushversion` is the version the node's handshake advertises; a value with no number in
    /// it is 0, and a negated option is 0 too.
    // Core: v24.0.7 src/net_processing.cpp:1577-1580
    #[test]
    fn pushversion_sets_the_advertised_version() {
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        let advertised = |argv: &[&str]| {
            let args = test_args(argv);
            let data_dir = args.get_data_dir_net().unwrap();
            let setup = amb::net_setup(125);
            let (_, ident) =
                net_config(&args, &params, &setup, &MasternodeRole::default(), &data_dir).unwrap();
            local_identity(&params, &ident).unwrap().advertised_version
        };
        assert_eq!(advertised(&[]), 70242);
        assert_eq!(advertised(&["-pushversion=70241"]), 70241);
        assert_eq!(advertised(&["-pushversion=x"]), 0);
        assert_eq!(advertised(&["-nopushversion"]), 0);
        let args = test_args(&["-pushversion=70241"]);
        let main = ChainParamsBuilder::new(CoreNetwork::Main, Release::V24_0).build().unwrap();
        assert_eq!(push_version(&args, &params).unwrap(), Some(70241));
        assert_eq!(push_version(&args, &main).unwrap(), None);
    }

    /// In prune mode the services leave `NODE_NETWORK` out and keep `NODE_NETWORK_LIMITED`.
    // Core: v24.0.2 src/init.cpp:1131, :2338-2351
    #[test]
    fn prune_mode_signals_node_network_limited_only() {
        let args = test_args(&[]);
        let data_dir = args.get_data_dir_net().unwrap();
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        for pruned in [false, true] {
            let setup = crate::init::checks::NetSetup {
                pruned,
                ..amb::net_setup(125)
            };
            let (cfg, ident) =
                net_config(&args, &params, &setup, &MasternodeRole::default(), &data_dir).unwrap();
            assert_eq!(ident.pruned, pruned);
            assert_eq!(cfg.local_services.has(ServiceFlags::NODE_NETWORK), !pruned);
            assert!(cfg.local_services.has(ServiceFlags::NODE_NETWORK_LIMITED));
        }
    }

    /// The core's `-whitelist` addresses are flipped to CJDNS when step 6 leaves CJDNS reachable
    /// (`-cjdnsreachable`, and `-onlynet` absent or naming it); otherwise they stay IPv6. Only a
    /// single address: a flipped `fc00::/8` is no subnet Core accepts (`CSubNet(addr, mask)`
    /// takes IPv4 and IPv6 only), an init error that `dashd_v24` compares.
    // Core: init.cpp:1880-1887, :2736-2741, netbase.cpp:773 MaybeFlipIPv6toCJDNS,
    // netaddress.cpp:925-931, :997-1017
    #[test]
    fn whitelist_subnets_follow_cjdns_reachability() {
        let cjdns = |argv: &[&str]| -> Vec<bool> {
            regtest_net_config(argv)
                .whitelist_incoming
                .iter()
                .map(|(s, _)| s.network().is_cjdns())
                .collect()
        };
        assert_eq!(cjdns(&["-cjdnsreachable", "-whitelist=fc00::1"]), [true]);
        assert_eq!(
            cjdns(&["-cjdnsreachable", "-onlynet=cjdns", "-whitelist=noban@fc00::1"]),
            [true]
        );
        assert_eq!(cjdns(&["-whitelist=fc00::1", "-whitelist=fc00::/8"]), [false, false]);
        assert_eq!(cjdns(&["-cjdnsreachable", "-onlynet=ipv4", "-whitelist=fc00::1"]), [false]);
    }

    /// `-maxsendbuffer` and `-maxreceivebuffer` reach the core as Core's `unsigned int` byte
    /// counts, `-bantime` as Core's `BanMan` default; nothing checks them.
    // Core: init.cpp:1713, :2617-2618, net.h:139-140, :1234-1235
    #[test]
    fn buffer_and_ban_options_reach_the_core() {
        let limits = |argv: &[&str]| {
            let c = regtest_net_config(argv);
            (c.send_buffer_max, c.recv_flood_size, c.ban_time)
        };
        assert_eq!(limits(&[]), (1_000_000, 5_000_000, 86_400));
        assert_eq!(
            limits(&["-maxsendbuffer=1", "-maxreceivebuffer=100", "-bantime=60"]),
            (1000, 100_000, 60)
        );
        assert_eq!(limits(&["-maxsendbuffer=x", "-maxreceivebuffer=0", "-bantime=-5"]), (0, 0, -5));
        assert_eq!(limits(&["-maxsendbuffer=-1"]).0, 4_294_966_296);
        assert_eq!(limits(&["-maxreceivebuffer=4294968"]).1, 704);
    }

    /// Core's `DEFAULT_PEER_CONNECT_TIMEOUT`, written out so that a changed constant fails.
    #[test]
    fn the_first_message_timeout_is_a_minute_by_default() {
        assert_eq!(regtest_net_config(&[]).peer_timeout, 60);
        assert_eq!(regtest_net_config(&["-peertimeout=7"]).peer_timeout, 7);
    }

    /// `-maxuploadtarget` reaches `NetConfig::max_outbound_limit` in bytes (default 0, binary M
    /// default unit), and rejects unparsable values with Core's init error.
    // Core: v24.0.2 src/init.cpp:1513-1515, :2616
    #[test]
    fn maxuploadtarget_reaches_the_core() {
        assert_eq!(regtest_net_config(&[]).max_outbound_limit, 0);
        assert_eq!(regtest_net_config(&["-nomaxuploadtarget"]).max_outbound_limit, 0);
        assert_eq!(regtest_net_config(&["-maxuploadtarget=1"]).max_outbound_limit, 1 << 20);
        assert_eq!(regtest_net_config(&["-maxuploadtarget=400M"]).max_outbound_limit, 400 << 20);
        assert_eq!(regtest_net_config(&["-maxuploadtarget=500k"]).max_outbound_limit, 500_000);
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        let args = test_args(&["-maxuploadtarget=abc"]);
        let data_dir = args.get_data_dir_net().unwrap();
        let err =
            net_config(&args, &params, &amb::net_setup(125), &MasternodeRole::default(), &data_dir)
                .err()
                .expect("invalid -maxuploadtarget must fail");
        assert_eq!(err, InitFailure::Error("Unable to parse -maxuploadtarget: 'abc'".to_owned()));
    }

    /// `-maxorphantxsize` reaches the `ProcessorOptions` that `attach` gives the peer logic,
    /// through step 6's `Net::new`.
    // Core: v24.0.2 src/net_processing.cpp:5023
    #[test]
    fn maxorphantxsize_reaches_the_processor() {
        let opts = |argv: &[&str]| {
            let dir = tempfile::tempdir().unwrap();
            let args = test_args(&[argv, &["-listen=0", "-dnsseed=0", "-fixedseeds=0"]].concat());
            let role = MasternodeRole::from_args(&args);
            let clock: Arc<dyn Clock> = Arc::new(dash_clock::SystemClock);
            Net::new(
                &args,
                &amb::regtest(),
                &amb::net_setup(125),
                role,
                clock,
                dir.path(),
                &crate::ui::Ui::unread(),
            )
            .unwrap()
            .processor_options()
        };
        assert_eq!(opts(&[]).max_orphan_tx_bytes, 10_000_000);
        assert_eq!(opts(&["-maxorphantxsize=3"]).max_orphan_tx_bytes, 3_000_000);
        assert_eq!(opts(&["-maxorphantxsize=4295"]).max_orphan_tx_bytes, 0x7fc0);
        assert!(opts(&["-blocksonly=1"]).blocks_only);
        assert!(!opts(&[]).tx_reconciliation);
        assert!(opts(&["-txreconciliation"]).tx_reconciliation);
    }

    /// `-maxtimeadjustment` reaches the core, which bounds the peers' median offset by it.
    // Core: timedata.cpp:80
    #[test]
    fn maxtimeadjustment_reaches_the_core() {
        assert_eq!(regtest_net_config(&[]).max_time_adjustment, 70 * 60);
        assert_eq!(regtest_net_config(&["-maxtimeadjustment=5"]).max_time_adjustment, 5);
    }

    /// `-socketevents` takes the platform's modes by their exact names and refuses the rest.
    // Core: init.cpp:1690-1694, util/sock.h:95-123
    #[test]
    fn socketevents_takes_the_platforms_modes() {
        assert_eq!(socket_events(&test_args(&[])).unwrap(), DEFAULT_SOCKET_EVENTS);
        for mode in SOCKET_EVENTS {
            assert_eq!(
                socket_events(&test_args(&[&format!("-socketevents={mode}")])).unwrap(),
                *mode
            );
        }
        for (arg, value) in [
            ("-socketevents=iocp", "iocp"),
            ("-socketevents=Select", "Select"),
            ("-socketevents=", ""),
        ] {
            let Err(InitFailure::Error(e)) = socket_events(&test_args(&[arg])) else {
                panic!("{arg}")
            };
            let start = format!(
                "Invalid -socketevents ('{value}') specified. Only these modes are supported: 'select'"
            );
            assert!(e.starts_with(&start), "{e}");
            #[cfg(target_os = "linux")]
            assert_eq!(e, format!("{start}, 'poll', 'epoll'"));
        }
    }

    /// `-addnode` and `-seednode` fill the config in order (the core's added-node list and
    /// `ADDR_FETCH` queue), `-forcednsseed` as a flag; `-noseednode` leaves no seed node but
    /// counts as given, as Core's `IsArgSet` does.
    // Core: init.cpp:2615, :2724; net.cpp:2706, :2973, :4044
    #[test]
    fn seed_and_added_node_options_fill_the_net_config() {
        let nodes = |argv: &[&str]| {
            let c = regtest_net_config(argv);
            (c.added_nodes, c.seed_nodes, c.seednode_arg_set, c.force_dns_seed)
        };
        let none: Vec<String> = Vec::new();
        assert_eq!(nodes(&[]), (none.clone(), none.clone(), false, false));
        assert_eq!(
            nodes(&["-addnode=a", "-seednode=s", "-addnode=b:1", "-forcednsseed"]),
            (vec!["a".to_owned(), "b:1".to_owned()], vec!["s".to_owned()], true, true)
        );
        assert_eq!(nodes(&["-noseednode", "-forcednsseed=0"]), (none.clone(), none, true, false));
    }

    /// Core's `src/test/data/asmap.raw` and its `feature_asmap.py` version hash.
    const ASMAP_RAW: &[u8] = include_bytes!("../../../dash-p2p/tests/data/asmap.raw");
    const ASMAP_VERSION: &str = "fec61fa21a9f46f3b17bdcd660d7f4cd90b966aad3aec593c99b35f0aca15853";

    /// Step 6's `-asmap`: no option logs `/16 prefix`; absolute, relative (under the net datadir),
    /// bare `-asmap` and `-asmap=` load the file and log its size and version; missing and
    /// unparsable files return Core's quoted init errors.
    // Core: init.cpp:1654-1674; util/asmap.cpp:197-222
    #[test]
    fn asmap_init_paths_errors_and_logs() {
        let capture = |argv: &[&str], setup: &dyn Fn(&Path)| {
            let args = test_args(argv);
            let data_dir = args.get_data_dir_net().unwrap();
            setup(&data_dir);
            let (logger, lines) = crate::init::test_logger();
            let res = tracing::subscriber::with_default(
                crate::logging::CoreSubscriber::new(Arc::clone(&logger)),
                || load_asmap(&args, &data_dir),
            );
            let log = lines.lock().unwrap().concat();
            (res, log, data_dir)
        };

        // No `-asmap`: `/16 prefix` line, empty bits.
        let (res, log, _) = capture(&[], &|_| {});
        assert!(res.unwrap().is_empty());
        assert_eq!(log, "Using /16 prefix for IP bucketing\n");

        // Absolute path.
        let outside = tempfile::tempdir().unwrap();
        let abs = outside.path().join("my-map-file.map");
        std::fs::write(&abs, ASMAP_RAW).unwrap();
        let abs_arg = format!("-asmap={}", abs.display());
        let (res, log, _) = capture(&[&abs_arg], &|_| {});
        assert!(!res.unwrap().is_empty());
        assert!(
            log.contains(&format!(
                "Opened asmap file \"{}\" (59 bytes) from disk\n",
                abs.display()
            )),
            "{log}"
        );
        assert!(log.contains(&format!("Using asmap version {ASMAP_VERSION} for IP bucketing\n")));

        // Relative path under net datadir.
        let (res, log, dd) = capture(&["-asmap=ASN_map"], &|dd| {
            std::fs::write(dd.join("ASN_map"), ASMAP_RAW).unwrap();
        });
        assert!(!res.unwrap().is_empty());
        let rel = dd.join("ASN_map");
        assert!(
            log.contains(&format!(
                "Opened asmap file \"{}\" (59 bytes) from disk\n",
                rel.display()
            )),
            "{log}"
        );
        assert!(log.contains(&format!("Using asmap version {ASMAP_VERSION} for IP bucketing\n")));

        // Bare `-asmap` and `-asmap=` both resolve to `<net_datadir>/ip_asn.map`.
        for arg in ["-asmap", "-asmap="] {
            let (res, log, dd) = capture(&[arg], &|dd| {
                std::fs::write(dd.join(DEFAULT_ASMAP_FILENAME), ASMAP_RAW).unwrap();
            });
            assert!(!res.unwrap().is_empty(), "{arg}");
            let def = dd.join(DEFAULT_ASMAP_FILENAME);
            assert!(
                log.contains(&format!(
                    "Opened asmap file \"{}\" (59 bytes) from disk\n",
                    def.display()
                )),
                "{arg}: {log}"
            );
            assert!(
                log.contains(&format!("Using asmap version {ASMAP_VERSION} for IP bucketing\n")),
                "{arg}: {log}"
            );
        }

        // Missing default file, plus a filename with `&` and `"` to verify `fs::quoted`.
        let (res, _, dd) = capture(&["-asmap"], &|_| {});
        assert_eq!(
            res,
            Err(InitFailure::Error(format!(
                "Could not find asmap file \"{}\"",
                dd.join(DEFAULT_ASMAP_FILENAME).display()
            )))
        );
        let (res, _, dd) = capture(&["-asmap=a&\"b.map"], &|_| {});
        assert_eq!(
            res,
            Err(InitFailure::Error(format!(
                "Could not find asmap file \"{}\"",
                dd.join("a&&&\"b.map").display()
            )))
        );

        // Empty file and truncated file: both fail to parse with Core's exact error and log.
        for (name, bytes) in [("empty.map", &[][..]), ("trunc.map", &ASMAP_RAW[..10])] {
            let arg = format!("-asmap={name}");
            let (res, log, dd) = capture(&[&arg], &|dd| {
                std::fs::write(dd.join(name), bytes).unwrap();
            });
            let path = dd.join(name);
            assert_eq!(
                res,
                Err(InitFailure::Error(format!(
                    "Could not parse asmap file \"{}\"",
                    path.display()
                )))
            );
            assert!(
                log.contains(&format!(
                    "Opened asmap file \"{}\" ({} bytes) from disk\n",
                    path.display(),
                    bytes.len()
                )),
                "{log}"
            );
            assert!(
                log.contains(&format!(
                    "Sanity check of asmap file \"{}\" failed\n",
                    path.display()
                )),
                "{log}"
            );
        }

        // `-noasmap`: empty relative path joins onto the net datadir with trailing separator.
        let (res, _, dd) = capture(&["-noasmap"], &|_| {});
        assert_eq!(
            res,
            Err(InitFailure::Error(format!(
                "Could not parse asmap file \"{}{}\"",
                dd.display(),
                std::path::MAIN_SEPARATOR
            )))
        );
    }

    /// `-checkaddrman` parses via `GetIntArg`, narrows to `int32_t`, and clamps to `[0, 1_000_000]`.
    // Core: addrdb.cpp:196 LoadAddrman; addrman.h:41
    #[test]
    fn checkaddrman_clamps_as_core_does() {
        let ratio = |argv: &[&str]| regtest_net_config(argv).check_addrman;
        assert_eq!(ratio(&[]), 0);
        assert_eq!(ratio(&["-checkaddrman=0"]), 0);
        assert_eq!(ratio(&["-checkaddrman=1"]), 1);
        assert_eq!(ratio(&["-checkaddrman=42"]), 42);
        assert_eq!(ratio(&["-checkaddrman=1000000"]), 1_000_000);
        assert_eq!(ratio(&["-checkaddrman=1000001"]), 1_000_000);
        assert_eq!(ratio(&["-checkaddrman=2147483647"]), 1_000_000);
        assert_eq!(ratio(&["-checkaddrman=-1"]), 0);
        assert_eq!(ratio(&["-checkaddrman=-1000"]), 0);
        // 2^31 narrows to `i32::MIN`, which clamps to 0 as `std::clamp<int32_t>` does.
        assert_eq!(ratio(&["-checkaddrman=2147483648"]), 0);
        assert_eq!(ratio(&["-checkaddrman=foo"]), 0);
        assert_eq!(ratio(&["-nocheckaddrman"]), 0);
    }

    /// `ASMapHealthCheck` text and level against `asmap.raw` and a small map with an unmapped
    /// peer, plus `CheckAddrman` logs under `-debug=addrman` (and silent without it).
    // Core: netgroup.cpp:114-128; addrman.cpp:1074-1079; logging/timer.h:38-73
    #[test]
    fn asmap_health_check_and_checkaddrman_logs() {
        let bits = dash_p2p::netgroup::NetGroupManager::decode_asmap(ASMAP_RAW);
        let ng = dash_p2p::netgroup::NetGroupManager::new(bits, false);
        let a = NetAddr::ipv4([101, 0, 0, 0]);
        let b = NetAddr::ipv4([101, 1, 0, 0]);
        assert_ne!(ng.mapped_as(&a), 0);
        assert_eq!(ng.mapped_as(&a), ng.mapped_as(&b));

        let (logger, lines) = crate::init::test_logger();
        tracing::subscriber::with_default(
            crate::logging::CoreSubscriber::new(Arc::clone(&logger)),
            || ng.asmap_health_check(&[a.clone(), b.clone()]),
        );
        assert_eq!(
            lines.lock().unwrap().concat(),
            "ASMap Health Check: 2 clearnet peers are mapped to 1 ASNs with 0 peers being unmapped\n"
        );

        // An unroutable clearnet address maps to ASN 0 and counts as unmapped.
        lines.lock().unwrap().clear();
        let unmapped = NetAddr::ipv4([127, 0, 0, 1]);
        tracing::subscriber::with_default(
            crate::logging::CoreSubscriber::new(Arc::clone(&logger)),
            || ng.asmap_health_check(&[a, unmapped]),
        );
        assert_eq!(
            lines.lock().unwrap().concat(),
            "ASMap Health Check: 2 clearnet peers are mapped to 1 ASNs with 1 peers being unmapped\n"
        );

        // CheckAddrman logs at DEBUG under category `addrman`: silent by default, logged with
        // `-debug=addrman`, with Core's exact prefix and `(%.2fms)` timing suffix.
        let am = dash_p2p::addrman::AddrMan::new(ng, true, 1, false, [0; 4]);
        lines.lock().unwrap().clear();
        tracing::subscriber::with_default(
            crate::logging::CoreSubscriber::new(Arc::clone(&logger)),
            || {
                let _ = am.size(None, None);
            },
        );
        assert!(lines.lock().unwrap().is_empty(), "silent without -debug=addrman");

        logger.enable_category(crate::logging::LogFlags::ADDRMAN);
        tracing::subscriber::with_default(
            crate::logging::CoreSubscriber::new(Arc::clone(&logger)),
            || {
                let _ = am.size(None, None);
            },
        );
        let log = lines.lock().unwrap().concat();
        assert!(log.contains("[addrman] CheckAddrman: new 0, tried 0, total 0 started\n"), "{log}");
        assert!(log.contains("[addrman] CheckAddrman: completed ("), "{log}");
        assert!(log.contains("ms)\n"), "{log}");
    }

    /// P4-4: `-capturemessages` is off by default and installs `FileCapture::new(data_dir)`
    /// under `<datadir>/<net>/message_capture` when enabled.
    // Core: v24.0.2 init.cpp:819; net.cpp:4885-4887, :5049-5084; net_processing.cpp:5939-5941
    #[test]
    fn capturemessages_wires_file_capture_under_net_datadir() {
        for off in
            [&[][..], &["-capturemessages=0"], &["-nocapturemessages"], &["-capturemessages=foo"]]
        {
            assert!(regtest_net_config(off).capture.is_none(), "{off:?}");
        }
        let params = Arc::new(
            ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap(),
        );
        let setup = amb::net_setup(125);
        for on in [&["-capturemessages"][..], &["-capturemessages=1"]] {
            let dir = tempfile::tempdir().unwrap();
            let args = test_args(on);
            let (cfg, _) =
                net_config(&args, &params, &setup, &MasternodeRole::default(), dir.path()).unwrap();
            let capture = cfg.capture.expect("capture installed");
            let addr = dash_p2p::Address {
                service: Service::new(NetAddr::ipv4([127, 0, 0, 1]), 19999),
                ..dash_p2p::Address::default()
            };
            capture.capture(1_700_000_000_000_000, &addr, "ping", &[1; 8], true);
            assert!(
                dir.path().join("message_capture/127.0.0.1_19999/msgs_recv.dat").is_file(),
                "{on:?}"
            );
        }
    }

    #[test]
    fn late_events_forwards_disconnected_while_bound() {
        use std::sync::Mutex;

        struct RecordingEvents {
            disconnected: Arc<Mutex<Vec<PeerId>>>,
        }

        impl NetEvents for RecordingEvents {
            fn wake(&self) {}

            fn disconnected(&self, peer: PeerId) {
                self.disconnected.lock().unwrap().push(peer);
            }

            fn initialize(&self, _: &NetCore, _: &PeerHandle, _: ServiceFlags) {}

            fn finalize(&self, _: &NetCore, _: &PeerHandle) {}
        }

        let unbound = LateEvents::default();
        unbound.disconnected(1);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder: Arc<dyn NetEvents> = Arc::new(RecordingEvents {
            disconnected: Arc::clone(&seen),
        });
        let events = LateEvents::default();
        assert!(events.0.set(Arc::downgrade(&recorder)).is_ok());

        events.disconnected(42);
        assert_eq!(*seen.lock().unwrap(), [42]);

        drop(recorder);
        events.disconnected(99);
        assert_eq!(*seen.lock().unwrap(), [42]);
    }

    /// The sweep's count check resets a synced `mn_sync`, notifying, when the table goes from
    /// empty to not, or back; a count that stays above zero does not, and nothing resets within
    /// 900 s of the last tip.
    // Core: v24.0.7 src/net.cpp:2243-2245; src/masternode/sync.cpp:27-44
    #[test]
    fn late_events_reset_mn_sync_when_the_table_empties_or_fills() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use dashd_masternode::sync::{BlockRef, MASTERNODE_SYNC_BLOCKCHAIN, NodeSyncNotifier};

        struct Resets(Arc<AtomicUsize>);

        impl NodeSyncNotifier for Resets {
            fn sync_reset(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn sync_finished(&self) {}
        }

        const T0: i64 = 1_700_000_000;
        let clock = Arc::new(dash_clock::MockClock::at(T0));
        let count = Arc::new(AtomicUsize::new(0));
        let sync = Arc::new(MasternodeSync::new(
            Arc::clone(&clock) as _,
            Box::new(Resets(Arc::clone(&count))),
        ));
        let finish = || {
            sync.switch_to_next_asset();
            sync.switch_to_next_asset();
            assert!(sync.is_synced());
        };
        let events = LateEvents::default();
        finish();
        events.num_connections_changed(0, 1);
        assert!(sync.is_synced(), "unbound");
        assert!(events.1.set(Arc::downgrade(&sync)).is_ok());

        for (prev, now, reset) in [
            (0, 1, true),
            (1, 0, true),
            (0, 8, true),
            (8, 0, true),
            (1, 2, false),
            (2, 1, false),
            (8, 3, false),
        ] {
            finish();
            let before = count.load(Ordering::SeqCst);
            events.num_connections_changed(prev, now);
            assert_eq!(sync.is_synced(), !reset, "{prev} -> {now}");
            let resets = count.load(Ordering::SeqCst) - before;
            assert_eq!(resets, usize::from(reset), "{prev} -> {now}");
        }

        finish();
        let tip = BlockRef {
            height: 1,
            hash: [1; 32],
        };
        sync.updated_block_tip(Some(tip), tip, false);
        clock.set_mocktime(T0 + 899);
        events.num_connections_changed(0, 1);
        events.num_connections_changed(1, 0);
        assert!(sync.is_synced(), "under 900 s");
        clock.set_mocktime(T0 + 900);
        events.num_connections_changed(0, 1);
        assert_eq!(sync.asset_id(), MASTERNODE_SYNC_BLOCKCHAIN);
    }

    /// `Net::attach` binds the node's `mn_sync` into the core's events: the first peer of an
    /// empty table resets a synced sync whose last tip is 900 s old. `loadblk` and its queued
    /// genesis `UpdatedBlockTip` finish first: in IBD it would reset the switch, and after the
    /// clock moves it would store the new time.
    // Core: v24.0.7 src/net.cpp:2237-2255, :2697-2698; src/masternode/sync.cpp:27-44, :121-158
    #[test]
    fn a_first_peer_resets_the_nodes_mn_sync() {
        use dash_p2p::{Address, Attach, ConnectionType, MemSocket};

        const T0: i64 = 1_700_000_000;
        let dir = tempfile::tempdir().unwrap();
        let mocktime = format!("-mocktime={T0}");
        let argv = ["-connect=0", "-dnsseed=0", "-fixedseeds=0", "-listen=0", &mocktime];
        let mut node = amb::node(dir.path(), &argv);
        assert!(node.join_import(), "loadblk ends");
        let signals = node.chain().expect("V runs").signals();
        signals.sync(&mut dashd_chainstate::chain::Blocking).expect("startup signals ran");
        let sync = node.mn_sync().expect("step 7");
        sync.switch_to_next_asset();
        sync.switch_to_next_asset();
        assert!(sync.is_synced());
        node.clock.set_mocktime(T0 + 900);
        let core = node.rpc_net().core().expect("step 12");
        assert!(core.peers().is_empty());
        let (ours, _theirs) = MemSocket::pair();
        core.attach(Attach {
            sock: Arc::new(ours),
            addr: Address {
                service: Service::new(NetAddr::ipv4([30, 1, 1, 1]), 19899),
                services: ServiceFlags::NODE_NETWORK,
                time: 0,
            },
            addr_bind: Service::default(),
            dest: None,
            conn_type: ConnectionType::Inbound,
            inbound_onion: false,
            permissions: Permissions::NONE,
            use_v2: false,
            grant: None,
            masternode: false,
            masternode_probe: false,
        });
        realv::until(|| !sync.is_synced());
        assert!(!sync.is_blockchain_synced());
    }
}
