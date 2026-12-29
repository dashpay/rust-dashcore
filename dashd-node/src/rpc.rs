//! The node's RPC server (`dashd-rpc`): what init starts at step 4a with `-server`
//! (`AppInitServers`), and what `Interrupt` and `Shutdown` stop, in Core's order.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_chain::{
    BlockId, ChainReader, EntryView, FlatFilePos, HeaderBatch, HeaderStop, HeadersResult, Status,
};
use dash_clock::{Clock as _, MockClock, SystemClock};
use dash_consensus::coins::stats::CoinStatsHashType;
use dash_consensus::coins::{BlockUndo, Coin};
use dash_consensus::deployments::EhfReadError;
use dash_consensus::primitives::{OutPoint, TxHash};
use dash_consensus::script::AddressType;
use dash_consensus::{Block, BlsCtx, Header};
use dash_evo::cbtx::historical::{
    Carrier, CarrierEntry, CarrierSource, CoinbaseClReader, HistoricalCl, HistoricalClError,
    load_carrier,
};
use dash_evo::locks::{self, IsdLock, LockError, QuorumScanView, SigRead};
use dash_evo::proof::ProofMemos;
use dash_llmq::sigenv::recovered_sig_readable;
use dash_llmq::signing::api::QuorumSigning;
use dash_p2p::dial::AddedNode;
use dash_p2p::permissions::permission_strings;
use dash_p2p::{
    Address, CommandString, ConnectionType, NetAddr, NetCore, Network, OpenRequest, OutMsg,
    Service, ServiceFlags, Target,
};
use dash_p2p_core::ClSig;
use dash_params::{BuriedDeployment, ChainSetup, LlmqType};
use dash_pkc::bls::{BlsSigBytes, core::BlsSigValue};
use dash_primitives::{BlockHash, Transaction};
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_chainstate::chain::{
    BlockFiles, BlockRpcError, BlockState, Blocking, ChainHandle, ChainLockSig, ChainQuery,
    ChainView, GetForBlockError, NoWaitGuard, NotTested, ValidationInterface, ValidationSignals,
    VerifyDbArgs, VerifyDbResult, WaitError, guess_verification_progress,
};
use dashd_chainstate::chain::{Fatal, FlushStateMode};
use dashd_chainstate::coins::{
    BlockRef, CoinsCache, CoinsDump, CoinsScan, CoinsScanError, CoinsStats, CoinsStatsError,
    OutPointKey,
};
use dashd_chainstate::connect::block_subsidy_after;
use dashd_coinjoin::server::ServerInfo;
use dashd_indexes::host::IndexFeeds;
use dashd_indexes::{
    AddressIndexReader as _, BlockRef as IndexBlock, CoinStatsReader as _, FilterIndexReader,
    FilterType, IndexError, IndexStatus as _, SpentIndexKey, SpentIndexReader,
    TimestampIndexReader as _, TxIndexReader as _,
};
use dashd_locks::chainlock::{ClVerdict, ClVerify as _, Read as ClRead};
use dashd_locks::is::manager::IsManager;
use dashd_locks::is::verify::NodeQuorumView;
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_masternode::sporks::SporkManager;
use dashd_masternode::sync::MasternodeSync;
use dashd_mempool::accept::view::{PackageCoins, mempool_view_coin};
use dashd_mempool::api::MempoolHandle;
use dashd_mempool::pool::PoolState;
use dashd_mining::{
    BlockTemplateSource as _, ChainTemplateSource, GbtEngine, TemplateError, TemplateTxs,
};
use dashd_net::ConnMan;
use dashd_net::stats::NodeStats;
use dashd_p2p::Shared;
use dashd_p2p::processing::bloom::BloomFilter;
use dashd_p2p::processing::eviction::fully_connected;
use dashd_p2p::processing::merkle::{merkle_block, partial_tree};
use dashd_p2p::processing::stats::NodeStateStats;
use dashd_rpc::blockchain::{
    Aborted, ActiveAtHeight, ActiveWindow, AddressDelta, AddressIndexView, AddressUnspent, Back,
    BestChainLock, BlockChange, BlockCommandError, BlockReadError, BloomFilterData, ChainState,
    ChainStateParams, ChainTipInfo, ChainTxError, ChainTxPoint, Chainman, ClLookupError,
    ClVerifyError, CoinStatsSnapshot, CoinStatsView, CreditPoolFacts, CreditPoolReadError,
    DeploymentError, DeploymentReport, HeaderFacts, HistoricalChainLock, IndexStatus, NodeChain,
    NodeChainState, ProcessedBlock, PruneInfo, PruneWindow, PublishedChain, ScanControl,
    SpentIndexView, SpentSeams, TimestampIndexView, TipInfo, TxOutBlock, TxOutProofError,
    TxOutSetDump, TxOutSetError, TxOutSetInfo, TxOutSetScan, UndoReadError, UnspentCoin, Window,
};
use dashd_rpc::coinjoin::{CoinJoinServerInfo, NodeCoinJoin};
use dashd_rpc::core_write::{CollateralTxLookup, SpentInfo, TxJsonParams};
use dashd_rpc::dash::{MnSync, NodeSporks, NodeSync, SporkRead, SporkRelay};
use dashd_rpc::http::{HttpServer, InitError};
use dashd_rpc::httprpc::HttpRpc;
use dashd_rpc::indexes::{
    BlockFilterRead, FilterHeaders, IndexSeams, IndexSummary, RetrievedTx, TxLookup,
};
use dashd_rpc::key_io::KeyIoParams;
use dashd_rpc::mining::{
    BlockCheck, Grind, LastBlockStats, Miner, MiningInfoParams, StateCatcher, TemplateRefusal,
    ValidationState,
};
use dashd_rpc::peers::{
    AddConnectionType, AddedNodeInfo, AddrmanCounts, AddrmanInfo, BannedRow, CORE_CLIENT_VERSION,
    ConnectionCounts, LocalAddress, NetTotals, NetworkInfo, NetworkReach, NodeAddress, NodeNet,
    PeerInfo, RawAddrman, RawAddrmanEntry, SetBan, UploadTarget,
};
use dashd_rpc::protocol::{
    RPC_CLIENT_INVALID_IP_OR_SUBNET, RPC_CLIENT_NODE_ALREADY_ADDED, RPC_INVALID_PARAMETER, RpcError,
};
use dashd_rpc::rawtransaction::{
    AssetUnlockMempool, IndexSet, IsLockView, IsReadFailed, PoolsError, UnlockPools, UnlockSeams,
};
use dashd_rpc::rest::{DEFAULT_REST_ENABLE, Rest, RestContext, UtxoRead};
use dashd_rpc::server::{NodeControl, RpcServer};
use dashd_rpc::wallet::WalletRpc;
use dashd_store::KvEngine;
use dashd_wallet_api::WalletLoader;

use crate::coinjoin::adapters::{floor_ancestor_hash, has_chain_lock};
use crate::governance::NodeGovernance;
use crate::indexes::{
    AddressIndexHandle, CoinStatsHandle, FilterIndexHandle, NodeIndexes, TimestampIndexHandle,
    TxIndexHandle,
};
use crate::init::flags::Prune;
use crate::logging::Logger;
use crate::mempool::NodeMempool;
use crate::p2p::active_mn::ActiveTipListener;
use crate::scheduler::Scheduler;
use crate::shutdown::ShutdownState;
use crate::ui::Ui;
use crate::warnings::Warnings;
use crate::{FULL_VERSION, InitFailure, PACKAGE_NAME, host};

pub(crate) mod evo;
mod gbt;
mod governance;
pub(crate) mod mempool;
mod proof;
mod scanblocks;
pub mod wallet;

pub use evo::register_protx_commands;
pub use gbt::GbtStatus;
pub use governance::register_governance_wallet_commands;

/// `key_io.cpp`'s reads of `Params()`: the chain's Base58 prefixes and Platform HRP.
pub fn key_io_params(params: &ChainSetup) -> KeyIoParams {
    let a = &params.addr_params;
    KeyIoParams {
        pubkey_address: a.pubkey_addr,
        script_address: a.script_addr,
        secret_key: a.secret_key,
        ext_public_key: a.ext_pubkey,
        ext_secret_key: a.ext_secret,
        platform_hrp: params.platform_hrp.map(str::to_owned),
        secret_memory: &dashd_rpc::KEY_MEMORY,
    }
}

/// Core's `AppInitServers` failing.
// Core: init.cpp:1636-1637
const HTTP_START_FAILED: &str = "Unable to start HTTP server. See debug log for details.";

/// What the commands reach of the node.
struct Control {
    logger: Arc<Logger>,
    shutdown: Arc<ShutdownState>,
    clock: Arc<MockClock>,
    startup_time: i64,
    /// `Params().IsMockableChain()`.
    mockable: bool,
    scheduler: Scheduler,
    /// V, which `setmocktime` and `mockscheduler` order themselves with.
    chain: Arc<ChainSlot>,
    /// The network, whose peer manager's scheduled tasks `mockscheduler` also moves.
    net: Arc<NetSlot>,
}

impl NodeControl for Control {
    fn start_shutdown(&self) {
        self.shutdown.start_shutdown();
    }

    fn shutdown_requested(&self) -> bool {
        self.shutdown.shutdown_requested()
    }

    fn now(&self) -> i64 {
        self.clock.node_now().secs()
    }

    fn startup_time(&self) -> i64 {
        self.startup_time
    }

    fn log_ips(&self) -> bool {
        self.logger.log_ips()
    }

    fn log_path(&self) -> String {
        self.logger.options().file_path.to_string_lossy().into_owned()
    }

    fn enable_log_category(&self, name: &str) -> bool {
        self.logger.enable_category_str(name)
    }

    fn disable_log_category(&self, name: &str) -> bool {
        self.logger.disable_category_str(name)
    }

    fn log_categories(&self) -> Vec<(&'static str, bool)> {
        self.logger.log_categories_list(false)
    }

    fn package_name(&self) -> &'static str {
        PACKAGE_NAME
    }

    fn full_version(&self) -> &'static str {
        FULL_VERSION
    }

    fn is_mockable_chain(&self) -> bool {
        self.mockable
    }

    /// Core holds `cs_main` so no validation sees the time change inside it. V's clock reads
    /// happen inside its turns, so the time is set in one of its own (a class R query) once V
    /// runs; before the load and after shutdown nothing validates. The wallets read this clock.
    // Core: rpc/node.cpp:266-283
    fn set_mocktime(&self, time: i64) {
        let clock = Arc::clone(&self.clock);
        let chain = self.chain.slot().as_ref().map(|w| w.chain.clone());
        match chain {
            Some(chain) => {
                // A V that stopped never runs the query: set it here then.
                let set = chain.query(move |_| clock.set_mocktime(time)).recv();
                if set.is_err() {
                    self.clock.set_mocktime(time);
                }
            }
            None => clock.set_mocktime(time),
        }
    }

    /// The peer manager runs a task this brings due on its next pass, which the call does not wait
    /// for.
    // Core: rpc/node.cpp:913-914
    fn mock_scheduler(&self, delta: Duration) {
        self.scheduler.mock_forward(delta);
        // Core: net_processing.cpp v24.0.2:2155, :2159
        if let Some(shared) = self.net.shared() {
            shared.mock_scheduler(delta);
        }
        let signals = self.chain.slot().as_ref().map(|w| w.signals.clone());
        if let Some(signals) = signals {
            let synced = signals.sync(&mut Blocking);
            debug_assert!(
                !matches!(synced, Err(WaitError::WaitOnVFromNoWaitTask)),
                "an RPC worker"
            );
        }
        self.scheduler.sync();
        // The work those tasks sent to V, such as governance's clean, which Core does in the task.
        let chain = self.chain.slot().as_ref().map(|w| w.chain.clone());
        if let Some(chain) = chain {
            _ = chain.query(|_| ()).recv();
        }
        let wallets = self.chain.wallets().clone();
        if let Some(wallets) = &wallets {
            wallets.mock_forward(delta);
        }
        drain(wallets.as_deref());
    }
}

/// `NodeContext::mn_sync` for `mnsync`: SP1's sync from its construction at step 7, before the
/// chainstate loads, until shutdown stops the RPC server (Core resets `mn_sync` after it,
/// init.cpp:416). Also `NodeContext::sporkman` for `spork`, from step 6 until the same point
/// (init.cpp:417).
#[derive(Default)]
pub struct SyncSlot {
    attached: Mutex<Option<Arc<SyncHandle>>>,
    sporks: Mutex<Option<Arc<SporkHandle>>>,
    /// `NodeContext::govman` for `gobject`, from step 7 until the same point.
    governance: Mutex<Option<Arc<NodeGovernance>>>,
    /// `NodeContext::active_ctx->GetCJServer()` for `getcoinjoininfo`, from step 12 until shutdown.
    coinjoin: Mutex<Option<CoinJoinInfo>>,
    /// The wallet's commands, for a node that has them.
    wallet: Mutex<Option<Arc<WalletRpc>>>,
}

type CoinJoinInfo = Arc<dyn Fn() -> ServerInfo + Send + Sync>;

struct SyncHandle(Arc<MasternodeSync>);

struct SporkHandle(Arc<SporkManager>);

impl SyncSlot {
    fn slot(&self) -> MutexGuard<'_, Option<Arc<SyncHandle>>> {
        self.attached.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Init constructed `mn_sync`.
    pub fn attach(&self, sync: &Arc<MasternodeSync>) {
        let handle = Arc::new(SyncHandle(Arc::clone(sync)));
        assert!(self.slot().replace(handle).is_none(), "init constructs mn_sync once");
    }

    /// Init constructed `sporkman`.
    pub fn attach_sporks(&self, sporks: &Arc<SporkManager>) {
        let handle = Arc::new(SporkHandle(Arc::clone(sporks)));
        let mut slot = self.sporks.lock().unwrap_or_else(|p| p.into_inner());
        assert!(slot.replace(handle).is_none(), "init constructs sporkman once");
    }

    /// Init constructed `govman`.
    pub fn attach_governance(&self, governance: &Arc<NodeGovernance>) {
        let mut slot = self.governance.lock().unwrap_or_else(|p| p.into_inner());
        assert!(slot.replace(Arc::clone(governance)).is_none(), "init constructs govman once");
    }

    /// Init started a masternode's CoinJoin server.
    pub fn attach_coinjoin(&self, info: impl Fn() -> ServerInfo + Send + Sync + 'static) {
        let mut slot = self.coinjoin.lock().unwrap_or_else(|p| p.into_inner());
        assert!(slot.replace(Arc::new(info)).is_none(), "init constructs the coinjoin server once");
    }

    /// Step 4a registered the wallet's commands.
    pub fn attach_wallet(&self, wallet: Arc<WalletRpc>) {
        *self.wallet.lock().unwrap_or_else(|p| p.into_inner()) = Some(wallet);
    }

    /// Shutdown: the commands no longer reach the sync, the sporks, governance or CoinJoin.
    pub fn detach(&self) {
        self.slot().take();
        self.sporks.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.governance.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.coinjoin.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.wallet.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

impl NodeCoinJoin for SyncSlot {
    fn server_info(&self) -> Option<CoinJoinServerInfo> {
        let info = self.coinjoin.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
        let info = info();
        Some(CoinJoinServerInfo {
            queue_size: info.queue_size,
            denomination: info.denomination,
            state: info.state.as_str(),
            entries_count: info.entries_count,
        })
    }

    fn wallet(&self) -> Option<Arc<WalletRpc>> {
        self.wallet.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl NodeSporks for SyncSlot {
    fn sporkman(&self) -> Option<Arc<dyn SporkRead>> {
        self.sporks.lock().unwrap_or_else(|p| p.into_inner()).clone().map(|h| h as _)
    }
}

impl SporkRead for SporkHandle {
    fn value(&self, id: dash_evo::spork::SporkId) -> i64 {
        self.0.value(id)
    }
    fn is_active(&self, id: dash_evo::spork::SporkId) -> bool {
        self.0.is_active(id)
    }
    fn update(
        &self,
        id: dash_evo::spork::SporkId,
        value: i64,
    ) -> Option<dash_evo::spork::SporkHash> {
        self.0.update_spork(id, value)
    }
}

impl NodeSync for SyncSlot {
    fn mn_sync(&self) -> Option<Arc<dyn MnSync>> {
        self.slot().clone().map(|h| h as _)
    }
}

impl MnSync for SyncHandle {
    fn asset_id(&self) -> i32 {
        self.0.asset_id()
    }
    fn asset_name(&self) -> &'static str {
        self.0.asset_name()
    }
    fn asset_start_time(&self) -> i64 {
        self.0.asset_start_time()
    }
    fn attempt(&self) -> i32 {
        self.0.attempt()
    }
    fn is_blockchain_synced(&self) -> bool {
        self.0.is_blockchain_synced()
    }
    fn is_synced(&self) -> bool {
        self.0.is_synced()
    }
    fn switch_to_next_asset(&self) {
        self.0.switch_to_next_asset();
    }
    fn reset(&self, force: bool) {
        self.0.reset(force, true);
    }
}

/// The chain the chain commands use: Core's `NodeContext::chainman`, V and the node's
/// validation signals from step 7 until shutdown stops the RPC server. Commands answer the init
/// message until step 13, so one that runs finds it attached.
#[derive(Default)]
pub struct ChainSlot {
    meta: OnceLock<Arc<MasternodeMetaMan>>,
    /// `llmq_ctx.sigman` for the recovered-signature commands, from step 7c.
    signing: OnceLock<evo::RpcSigning>,
    /// `node.active_ctx->shareman` and the quorum selection for the signing commands, from step
    /// 7c.
    sign: OnceLock<evo::RpcSign>,
    /// `quorum dkgstatus`' reads outside V, from step 7c on a masternode or an observer.
    dkg: OnceLock<Arc<dyn evo::DkgStatusSource>>,
    /// Step 7c: the NetQuorum `quorum getdata` requests through, until shutdown detaches the slot.
    net_quorum: Mutex<Option<crate::p2p::quorum_net::NodeNetQuorum>>,
    /// Step 7c: the quorum caches `quorum info` reads outside V, until shutdown detaches the slot.
    quorum_cache: Mutex<Option<evo::QuorumCache>>,
    /// `simDkgErrorMap`: the node's one store, which `quorum dkgsimerror` sets and the DKG
    /// runtime's sessions read.
    #[cfg(feature = "dkg-runtime")]
    dkg_sim: Arc<dashd_quorums::dkg::runtime::SimRates>,
    /// `node.active_ctx->nodeman` for `masternode status`, from step 7c on a masternode.
    active: OnceLock<Arc<dashd_masternode::active::ActiveMasternode>>,
    /// The active masternode's tip duties, from step 7c on a masternode.
    active_tips: OnceLock<Weak<ActiveTipListener>>,
    /// The spork manager, from step 4a.
    sporks: OnceLock<Weak<SporkManager>>,
    deprecated: OnceLock<DeprecatedRpc>,
    llmq_types: OnceLock<Vec<u8>>,
    /// `-prune`'s mode, which [`ChainSlot::attach`] gives the commands; off unless set first.
    prune: OnceLock<Prune>,
    attached: Mutex<Option<Writer>>,
    /// What `getquorumproofchain`, `verifyquorumproofchain` and `getchainlockbyheight` keep
    /// between requests, for the process as in Core.
    proof_memos: Arc<ProofMemos>,
    /// The server whose commands use the slot: Core's `rpc_interruption_point` is its
    /// `IsRPCRunning()` turning false.
    server: ServerChain,
    /// Core's `latestblock`, which the waits read and V's `NotifyBlockTip` feeds (RP1a-2a).
    block_change: Arc<BlockChange>,
    /// The node's mempool from step 7 until shutdown detaches the slot.
    mempool: Mutex<Option<Arc<NodeMempool>>>,
    /// The network dump path and logger used by `savemempool`.
    mempool_dump: Mutex<Option<(PathBuf, Arc<Logger>)>>,
    /// `g_txindex` and the index host, from step 7's end.
    indexes: Mutex<Option<IndexParts>>,
    /// `llmq_ctx.isman` from step 7 until shutdown detaches the slot.
    isman: Mutex<Option<Arc<IsManager>>>,
    /// The ChainLock handler and the processor's shared half, from step 12 until shutdown
    /// detaches the slot.
    cl_intake: Mutex<Option<(crate::locks::SharedHandler, Arc<Shared>)>>,
    /// `g_zmq_notification_interface` for `getzmqnotifications`, from step 6.
    #[cfg(feature = "zmq")]
    zmq: Arc<OnceLock<Arc<dashd_rpc::zmq::NotificationInterface>>>,
    /// `node.wallet_loader` from step 4a until shutdown detaches the slot; none with the wallet
    /// disabled.
    wallets: Mutex<Option<Arc<dyn WalletLoader>>>,
}

/// [`WalletLoader::drain`], which only fails once the wallets have closed.
fn drain(wallets: Option<&dyn WalletLoader>) {
    if let Some(Err(e)) = wallets.map(WalletLoader::drain) {
        tracing::debug!("the wallets were not drained: {e}");
    }
}

/// The servers a slot's command tables were built on, the newest last, read without a lock: a
/// tip waiter's predicate reads `IsRPCRunning()` from it (`TipWatch::wait_while`).
#[derive(Default)]
struct ServerChain {
    server: Weak<RpcServer>,
    next: OnceLock<Box<ServerChain>>,
}

impl ServerChain {
    fn newest(&self) -> &ServerChain {
        let mut link = self;
        while let Some(next) = link.next.get() {
            link = next;
        }
        link
    }

    fn get(&self) -> Weak<RpcServer> {
        self.newest().server.clone()
    }

    fn push(&self, server: Weak<RpcServer>) {
        let mut link = Box::new(ServerChain {
            server,
            next: OnceLock::new(),
        });
        while let Err(back) = self.newest().next.set(link) {
            link = back;
        }
    }

    // Core: v24.0.2 src/rpc/server.cpp:338-341
    fn running(&self) -> bool {
        self.running_between(&mut || {})
    }

    /// [`Self::running`] with `between` run after each sample: a link published by then is
    /// sampled in turn, so the answer is the newest server's.
    fn running_between(&self, between: &mut dyn FnMut()) -> bool {
        let mut link = self.newest();
        loop {
            let running = link.server.upgrade().is_some_and(|s| s.is_running());
            between();
            match link.next.get() {
                None => return running,
                Some(next) => link = next.newest(),
            }
        }
    }
}

/// The node's indexes as `getrawtransaction`, `getindexinfo` and `getblockfilter` read them.
struct IndexParts {
    txindex: Option<TxIndexHandle>,
    filters: Option<FilterIndexHandle>,
    host: Option<NodeIndexes>,
}

impl ChainSlot {
    fn slot(&self) -> MutexGuard<'_, Option<Writer>> {
        self.attached.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `-prune`'s mode, set once before [`attach`](Self::attach).
    pub fn set_prune(&self, prune: Prune) {
        let _ = self.prune.set(prune);
    }

    /// V has started on the loaded chainstate; `signals` are the node's, which V signals on,
    /// `files` a reader of V's block files of the slot's own (`getblock`), `miner` the node's one
    /// block assembler over `chain` (`generate*`), and `coins` V's coins cache (`gettxout`);
    /// `None`s in tests without them. `sporkman` is attached before, or every read of a block's
    /// facts takes a turn on V.
    pub fn attach(
        &self,
        chain: &ChainHandle,
        signals: &ValidationSignals,
        files: Option<Arc<dyn BlockFiles + Sync>>,
        miner: Option<Arc<ChainTemplateSource>>,
        coins: Option<CoinsRead>,
    ) {
        let server = self.server.get();
        let writer = Writer {
            chain: chain.clone(),
            active_tips: Weak::new(),
            signals: signals.clone(),
            prune: self.prune.get().copied().unwrap_or(Prune::Off),
            server,
            files,
            miner,
            coins,
            gbt: None,
            llmq: None,
            cl_intake: None,
            wallets: None,
            indexes: None,
            mempool: None,
            sporks: self.sporks.get().cloned().unwrap_or_default(),
            proof_memos: Arc::clone(&self.proof_memos),
        };
        assert!(self.slot().replace(writer).is_none(), "the chainstate loads once");
    }

    /// Shutdown: the commands no longer reach V or the indexes, whose handles (and the stores
    /// behind them) are not kept past the data directory's lock, nor the mempool.
    pub fn detach(&self) {
        self.slot().take();
        self.mempool.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.index_parts().take();
        self.isman().take();
        self.cl_intake.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.net_quorum.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.quorum_cache.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.wallets().take();
    }

    fn wallets(&self) -> MutexGuard<'_, Option<Arc<dyn WalletLoader>>> {
        self.wallets.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Step 4a's wallets.
    pub fn attach_wallets(&self, wallets: Arc<dyn WalletLoader>) {
        *self.wallets() = Some(wallets);
    }

    /// Waits until the wallets have taken in what V's signals told them. Core's wallets do so on
    /// the thread of the validation queue, so a wait for the queue is a wait for them.
    fn drain_wallets(&self) {
        let wallets = self.wallets().clone();
        drain(wallets.as_deref());
    }

    /// The BLS scheme at V's tip (Core's `bls::bls_legacy_scheme`).
    pub(crate) fn bls(&self) -> Option<BlsCtx> {
        self.slot().as_ref().map(|writer| writer.chain.view().bls)
    }

    /// Step 12's ChainLock handler and shared half, for `submitchainlock`.
    pub(crate) fn attach_chainlocks(&self, cl: Option<(crate::locks::SharedHandler, Arc<Shared>)>) {
        *self.cl_intake.lock().unwrap_or_else(|p| p.into_inner()) = cl;
    }

    /// Step 7's InstantSend manager, for the commands' `instantlock` and `instantsendlocks`.
    pub fn attach_instantsend(&self, manager: Arc<IsManager>) {
        *self.isman() = Some(manager);
    }

    fn isman(&self) -> MutexGuard<'_, Option<Arc<IsManager>>> {
        self.isman.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The node's mempool, which step 7 built, for the commands that read it
    /// (`getassetunlockstatuses`, `getrawmempool`, `getmempoolinfo`, `getrawtransaction`,
    /// `savemempool`). Core v24.0.0 `src/rpc/server_util.cpp:47`, `EnsureMemPool`.
    pub fn attach_mempool(&self, pool: Arc<NodeMempool>) {
        *self.mempool.lock().unwrap_or_else(|p| p.into_inner()) = Some(pool);
    }

    pub fn set_mempool_dump(&self, path: PathBuf, logger: &Arc<Logger>) {
        *self.mempool_dump.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((path, Arc::clone(logger)));
    }

    fn index_parts(&self) -> MutexGuard<'_, Option<IndexParts>> {
        self.indexes.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Step 7c on a masternode.
    pub(crate) fn attach_active_tips(&self, tips: Weak<ActiveTipListener>) {
        assert!(self.active_tips.set(tips).is_ok(), "the active masternode attaches once");
    }

    /// Init constructed `sporkman`.
    pub fn attach_sporks(&self, sporks: &Arc<SporkManager>) {
        debug_assert!(self.slot().is_none(), "sporkman attaches before the chain");
        let set = self.sporks.set(Arc::downgrade(sporks));
        assert!(set.is_ok(), "init constructs sporkman once");
    }

    /// Step 7's end registered the indexes: `txindex` is `None` with `-txindex=0`, `filters`
    /// without `-blockfilterindex`, and `host` with no index.
    pub fn attach_indexes(
        &self,
        txindex: Option<TxIndexHandle>,
        filters: Option<FilterIndexHandle>,
        host: Option<NodeIndexes>,
    ) {
        let parts = IndexParts {
            txindex,
            filters,
            host,
        };
        assert!(self.index_parts().replace(parts).is_none(), "the indexes register once");
    }

    fn txindex(&self) -> Option<TxIndexHandle> {
        self.index_parts().as_ref()?.txindex.clone()
    }

    /// Where step 6 sets the ZMQ interface `getzmqnotifications` lists.
    #[cfg(feature = "zmq")]
    pub(crate) fn zmq(&self) -> &OnceLock<Arc<dashd_rpc::zmq::NotificationInterface>> {
        &self.zmq
    }

    /// The waits' `latestblock`, for V's `uiInterface` sink.
    pub fn block_change(&self) -> &Arc<BlockChange> {
        &self.block_change
    }

    /// Init's `RPCNotifyBlockChange(ActiveTip())` before the warmup ends: the attached chain's
    /// tip, or none.
    // Core: init.cpp:2761-2769
    pub fn notify_loaded_tip(&self) {
        let tip = self.published().and_then(|chain| {
            let height = chain.height();
            u32::try_from(height).ok().map(|h| (chain.block_hash(height), h))
        });
        self.block_change.set_tip(tip);
    }
}

impl NodeChain for ChainSlot {
    fn published(&self) -> Option<Box<dyn PublishedChain>> {
        let slot = self.slot();
        let chain = &slot.as_ref()?.chain;
        Some(Box::new(Published {
            view: chain.view(),
            reader: chain.reader().clone(),
        }))
    }

    fn chainman(&self) -> Option<Box<dyn Chainman>> {
        let mut writer = self.slot().as_ref()?.clone();
        writer.llmq = self.sign.get().map(evo::RpcSign::cl_parts);
        writer.active_tips = self.active_tips.get().cloned().unwrap_or_default();
        writer.cl_intake = self.cl_intake.lock().unwrap_or_else(|p| p.into_inner()).clone();
        writer.wallets = self.wallets().clone();
        writer.indexes =
            self.index_parts().as_ref().and_then(|p| p.host.as_ref()).map(NodeIndexes::feeds);
        Some(Box::new(writer))
    }

    fn coinstats(&self) -> Option<Box<dyn CoinStatsView>> {
        let stats =
            self.index_parts().as_ref().and_then(|parts| parts.host.as_ref())?.coinstats()?;
        let chain = self.slot().as_ref()?.chain.clone();
        Some(Box::new(NodeCoinStats {
            stats,
            chain,
        }))
    }

    /// One V query turn, as Core's `cs_main` scope: the coins, then the tip. With
    /// `check_mempool` the pool's read lock is taken inside the turn, as Core's
    /// `LOCK2(cs_main, mempool->cs)`: V, then the pool, then the coins cell (§3's order). No
    /// holder of the pool lock waits for V, and V's turns run outside its holds. A pool not yet
    /// attached (or detached) reads as an empty one.
    // Core: v24.0.3 src/rest.cpp:905-931
    fn utxos(&self, outs: &[OutPoint], check_mempool: bool) -> Result<UtxoRead, Aborted> {
        self.read_utxos(outs, check_mempool.then_some(PoolSpent::AskedFirst))
    }
}

impl ChainSlot {
    /// [`NodeChain::utxos`] with the pool read as `spent` says, or not at all.
    fn read_utxos(&self, outs: &[OutPoint], spent: Option<PoolSpent>) -> Result<UtxoRead, Aborted> {
        let (chain, coins) = {
            let slot = self.slot();
            let writer = slot.as_ref().ok_or(Aborted)?;
            (writer.chain.clone(), writer.coins.clone().ok_or(Aborted)?)
        };
        let pool = spent
            .map(|spent| (self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone(), spent));
        let outs = outs.to_vec();
        let read = chain.query(move |q| {
            let coins = match pool {
                None => outs.iter().map(|out| coins(out).map(|(coin, _)| coin)).collect(),
                Some((pool, spent)) => pool_coins(pool.as_deref(), &coins, &outs, spent),
            }?;
            let (tip, _) = q.chain.private_tip().ok_or(Aborted)?;
            Ok(UtxoRead {
                height: tip.height as i32,
                hash: tip.hash,
                coins,
            })
        });
        read.recv().unwrap_or(Err(Aborted))
    }
}

/// Whether a coin the pool spends is a miss. The order shows when the coins read fails.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PoolSpent {
    /// `FindCoins`: it is still a coin.
    Kept,
    /// `rest_getutxos`: a miss, and the coin is not read.
    AskedFirst,
    /// `gettxout`: a miss once the coin is read.
    AskedLast,
}

/// `CCoinsViewMemPool(&CoinsTip(), *mempool).GetCoin(out)` for each outpoint under the pool's
/// read lock: the pool's output, then the coins tip. An outpoint `mempool->isSpent` (`mapNextTx`)
/// names is a miss as `spent` says. No pool reads as an empty one.
// Core: v24.0.3 src/rest.cpp:911-913; src/node/coin.cpp:12-24; src/txmempool.cpp:1954-1975
fn pool_coins(
    pool: Option<&NodeMempool>,
    coins: &CoinsRead,
    outs: &[OutPoint],
    spent: PoolSpent,
) -> Result<Vec<Option<Coin>>, Aborted> {
    let aborted = || Fatal::new(dashd_rpc::blockchain::ABORTED);
    let mut base = |out: &OutPoint| coins(out).map(|(coin, _)| coin).map_err(|_| aborted());
    let package = PackageCoins::default();
    let mut read = |pool: &PoolState| {
        outs.iter()
            .map(|out| {
                let is_spent = || pool.next_tx().contains_key(out);
                if spent == PoolSpent::AskedFirst && is_spent() {
                    return Ok(None);
                }
                let coin =
                    mempool_view_coin(&package, pool, out, &mut base).map_err(|_| Aborted)?;
                Ok(coin.filter(|_| spent != PoolSpent::AskedLast || !is_spent()))
            })
            .collect()
    };
    let _order = LockOrderGuard::enter(LockRank::Mempool);
    match pool {
        Some(pool) => read(&pool.pool().read()),
        None => read(&PoolState::default()),
    }
}

/// `g_coin_stats_index`. The block id is resolved off V; `LookUpStats` reads the index DB.
struct NodeCoinStats {
    stats: CoinStatsHandle,
    chain: ChainHandle,
}

impl CoinStatsView for NodeCoinStats {
    fn block_until_synced(&self) -> bool {
        self.stats.block_until_synced()
    }

    fn best_height(&self) -> u32 {
        self.stats.summary().best_block_height
    }

    fn look_up(&self, hash: &BlockHash, height: u32) -> Option<CoinStatsSnapshot> {
        let reader = self.chain.reader();
        let block = BlockRef {
            id: reader.lookup(hash)?,
            hash: *hash,
            height,
        };
        let entry = self.stats.look_up_stats(&block).ok().flatten()?;
        Some(CoinStatsSnapshot {
            muhash: entry.muhash,
            txouts: entry.txouts,
            bogo_size: entry.bogo_size,
            total_amount: entry.total_amount,
            total_unspendable: entry.total_unspendable,
            prevout_spent: entry.prevout_spent,
            coinbase: entry.coinbase,
            new_outputs_ex_coinbase: entry.new_outputs_ex_coinbase,
            unspendables_genesis: entry.unspendables_genesis,
            unspendables_scripts: entry.unspendables_scripts,
            unspendables_unclaimed_rewards: entry.unspendables_unclaimed_rewards,
        })
    }
}

/// Core's `GetTransaction` over the node's mempool and `g_txindex`. Without a block the pool is
/// read under one short read lock, off V; an unattached pool is a miss. No slot lock is held
/// across a pool or index read, nor the pool's lock across the index read or wait.
impl TxLookup for ChainSlot {
    fn txindex_ready(&self) -> Option<bool> {
        self.txindex().map(|txindex| txindex.block_until_synced())
    }

    // Core: v24.0.0 src/node/transaction.cpp:126-156 GetTransaction
    fn get_transaction(&self, block: Option<&BlockHash>, txid: &TxHash) -> Option<RetrievedTx> {
        let txindex = self.txindex();
        let Some(block) = block else {
            let pool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let lookup = |txid: &TxHash| {
                let tx = (&**pool.as_ref()?.pool() as &dyn MempoolHandle).read(|r| r.get(txid))?;
                Some(Arc::new(tx.to_mutable()))
            };
            return crate::indexes::get_transaction(Some(&lookup), txindex.as_ref(), txid);
        };
        let (tx, hash) = txindex?.find_tx(txid).ok().flatten()?;
        (hash == *block).then_some((tx, Some(hash)))
    }

    // Core: node/transaction.cpp:132-144
    fn find_tx(&self, txid: &TxHash) -> Option<(Arc<Transaction>, BlockHash)> {
        self.txindex()?.find_tx(txid).ok().flatten()
    }

    fn try_find_tx(&self, txid: &TxHash) -> Result<Option<(Arc<Transaction>, BlockHash)>, String> {
        let found = self.txindex().map(|i| index_read_rpc(i.find_tx(txid))).transpose()?;
        Ok(found.flatten())
    }

    fn try_get_transaction(
        &self,
        block: Option<&BlockHash>,
        txid: &TxHash,
    ) -> Result<Option<RetrievedTx>, String> {
        let txindex = self.txindex();
        if let Some(block) = block {
            let found = txindex.map(|i| index_read_rpc(i.find_tx(txid))).transpose()?.flatten();
            return Ok(found.filter(|(_, h)| h == block).map(|(tx, h)| (tx, Some(h))));
        }
        let p = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let pool = |id: &TxHash| {
            let tx = (&**p.as_ref()?.pool() as &dyn MempoolHandle).read(|r| r.get(id))?;
            Some(Arc::new(tx.to_mutable()))
        };
        index_read_rpc(crate::indexes::try_get_transaction(Some(&pool), txindex.as_ref(), txid))
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        let host = self.index_parts().as_ref().and_then(|p| p.host.clone());
        let summaries = host.map_or_else(Vec::new, |host| host.summaries());
        summaries
            .into_iter()
            .map(|s| IndexSummary {
                name: s.name,
                synced: s.synced,
                best_block_height: s.best_block_height,
            })
            .collect()
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:3073-3082 getblockfilter
    fn block_filter(&self, name: Option<&str>, block: Option<&BlockHash>) -> BlockFilterRead {
        let index = match self.filter_index(name.unwrap_or(FilterType::Basic.name())) {
            Ok(index) => index,
            Err(refused) => return refused,
        };
        let Some(hash) = block else {
            return BlockFilterRead::Enabled;
        };
        let block = self.filter_block(hash);
        let ready = index.block_until_synced();
        let block = block.as_ref();
        BlockFilterRead::Looked {
            ready,
            filter: block.and_then(|b| index_read(index.filter(b))).map(|f| f.encoded().to_vec()),
            header: block.and_then(|b| index_read(index.filter_header(b))).map(|h| *h.as_bytes()),
        }
    }

    fn try_block_filter(
        &self,
        name: Option<&str>,
        block: Option<&BlockHash>,
    ) -> Result<BlockFilterRead, String> {
        let name = name.unwrap_or(FilterType::Basic.name());
        let (Ok(index), Some(hash)) = (self.filter_index(name), block) else {
            return Ok(self.block_filter(Some(name), None));
        };
        let block = self.filter_block(hash);
        let ready = index.block_until_synced();
        let filter = block.as_ref().map(|b| index_read_rpc(index.filter(b))).transpose()?.flatten();
        let header = block.as_ref().filter(|_| filter.is_some());
        let header = header.map(|b| index_read_rpc(index.filter_header(b))).transpose()?.flatten();
        Ok(BlockFilterRead::Looked {
            ready,
            filter: filter.map(|f| f.encoded().to_vec()),
            header: header.map(|h| *h.as_bytes()),
        })
    }

    // Core: v24.0.3 src/rest.cpp:432-479 rest_filter_header
    fn filter_headers(
        &self,
        name: &str,
        blocks: &[BlockHash],
    ) -> Result<FilterHeaders, BlockFilterRead> {
        let index = self.filter_index(name)?;
        let blocks: Vec<Option<IndexBlock>> = blocks.iter().map(|h| self.filter_block(h)).collect();
        let ready = index.block_until_synced();
        let headers = blocks.iter().map(|block| {
            block.as_ref().and_then(|b| index_read(index.filter_header(b))).map(|h| *h.as_bytes())
        });
        Ok((ready, headers.collect()))
    }
}

impl CollateralTxLookup for ChainSlot {
    fn find_tx(&self, txid: &TxHash) -> Option<Arc<Transaction>> {
        self.txindex()?.find_tx(txid).ok().flatten().map(|(tx, _)| tx)
    }

    fn block_until_synced(&self) {
        if let Some(txindex) = self.txindex() {
            txindex.block_until_synced();
        }
    }
}

impl ChainSlot {
    /// `BlockFilterTypeByName`, then `GetBlockFilterIndex`: Dash has the one basic index.
    fn filter_index(&self, name: &str) -> Result<FilterIndexHandle, BlockFilterRead> {
        let ty = FilterType::by_name(name).ok_or(BlockFilterRead::Unknown)?;
        let index = match ty {
            FilterType::Basic => self.index_parts().as_ref().and_then(|p| p.filters.clone()),
        };
        index.ok_or(BlockFilterRead::Disabled {
            name: ty.name(),
        })
    }

    /// The block's index entry, read before the index wait so no chain lock is held across it.
    fn filter_block(&self, hash: &BlockHash) -> Option<IndexBlock> {
        let slot = self.slot();
        let reader = slot.as_ref()?.chain.reader();
        let id = reader.lookup(hash)?;
        let entry = reader.entry(id)?;
        Some(IndexBlock {
            id,
            hash: entry.hash,
            height: entry.height,
        })
    }
}

/// One index lookup: an error is a logged miss.
// Core: v24.0.2 src/index/blockfilterindex.cpp:439-477 LookupFilter, LookupFilterHeader
fn index_read<T, E: std::fmt::Display>(read: Result<Option<T>, E>) -> Option<T> {
    read.unwrap_or_else(|e| {
        tracing::error!("{e}");
        None
    })
}

/// One RPC index lookup: a store error throws; any other error is a logged miss.
fn index_read_rpc<T>(read: Result<Option<T>, IndexError>) -> Result<Option<T>, String> {
    match read {
        Err(IndexError::Store(s)) => Err(crate::instantsend::read_thrown(&s).what.into_owned()),
        other => Ok(index_read(other)),
    }
}

impl NodeChainState for ChainSlot {
    fn chain_state(&self) -> Option<Box<dyn ChainState>> {
        let mut writer = self.slot().as_ref()?.clone();
        writer.mempool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        Some(Box::new(writer))
    }

    /// One V query turn, with the pool's read lock taken inside it as [`utxos`](Self::utxos)
    /// does.
    fn find_coins(&self, outs: &[OutPoint]) -> Option<Result<Vec<Option<Coin>>, Aborted>> {
        let (chain, coins) = {
            let slot = self.slot();
            let writer = slot.as_ref()?;
            (writer.chain.clone(), writer.coins.clone())
        };
        let Some(coins) = coins else {
            return Some(Err(Aborted));
        };
        let pool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let outs = outs.to_vec();
        let read =
            chain.query(move |_| pool_coins(pool.as_deref(), &coins, &outs, PoolSpent::Kept));
        Some(read.recv().unwrap_or(Err(Aborted)))
    }

    fn pooled_txout(&self, out: &OutPoint) -> Result<Option<UnspentCoin>, Aborted> {
        let mut read = self.read_utxos(&[*out], Some(PoolSpent::AskedLast))?;
        Ok(read.coins.pop().flatten().map(|coin| UnspentCoin {
            coin,
            best_block: read.hash,
            best_height: read.height as u32,
        }))
    }

    fn timestamp_index(&self) -> Option<Box<dyn TimestampIndexView>> {
        let index = self.index_parts().as_ref()?.host.as_ref()?.timestamps()?;
        Some(Box::new(NodeTimestamps(index)))
    }

    fn address_index(&self) -> Option<Box<dyn AddressIndexView>> {
        let index = self.index_parts().as_ref()?.host.as_ref()?.addresses()?;
        Some(Box::new(NodeAddresses(index)))
    }

    fn spent_index(&self) -> Option<Box<dyn SpentIndexView>> {
        let index = self.index_parts().as_ref()?.host.as_ref()?.spent()?;
        Some(Box::new(NodeSpent(index)))
    }
}

/// `node.spent_index`, over the host's reader or a test's.
struct NodeSpent(Arc<dyn SpentIndexReader>);

impl SpentIndexView for NodeSpent {
    fn block_until_synced(&self) -> bool {
        self.0.block_until_synced()
    }

    fn summary(&self) -> (bool, u32) {
        let summary = self.0.summary();
        (summary.synced, summary.best_block_height)
    }

    // Core: v24.0.2 src/index/spentindex.cpp:160-163, src/dbwrapper.h:287-327
    fn spent_info(&self, outpoint: &OutPoint) -> Result<Option<SpentInfo>, String> {
        let key = SpentIndexKey {
            txid: outpoint.txid(),
            index: outpoint.index(),
        };
        let value = match self.0.spent_info(&key) {
            Ok(Some(value)) => value,
            Ok(None) | Err(IndexError::Corrupt(_)) => return Ok(None),
            Err(IndexError::Store(status)) => {
                return Err(crate::instantsend::read_thrown(&status).what.into_owned());
            }
            Err(e) => return Err(e.to_string()),
        };
        Ok(Some(SpentInfo {
            txid: value.txid,
            input_index: value.input_index,
            height: value.height,
            amount: value.amount,
            address_type: value.address_type,
            address_bytes: *value.address_hash.as_bytes(),
        }))
    }
}

/// `node.address_index`.
struct NodeAddresses(AddressIndexHandle);

impl AddressIndexView for NodeAddresses {
    fn block_until_synced(&self) -> bool {
        self.0.block_until_synced()
    }

    fn best_height(&self) -> u32 {
        self.0.summary().best_block_height
    }

    fn address_index(
        &self,
        address_type: AddressType,
        address_bytes: [u8; 20],
        start: i32,
        end: i32,
    ) -> Result<Vec<AddressDelta>, String> {
        let rows = self.0.address_index(address_type, address_bytes.into(), start, end);
        let rows = rows.map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(k, amount)| AddressDelta {
                address_type: k.address_type,
                address_bytes: *k.address_bytes.as_bytes(),
                block_height: k.block_height,
                block_tx_pos: k.block_tx_pos,
                txid: k.tx_hash,
                tx_index: k.tx_index,
                amount,
            })
            .collect())
    }

    fn address_unspent(
        &self,
        address_type: AddressType,
        address_bytes: [u8; 20],
    ) -> Result<Vec<AddressUnspent>, String> {
        let rows = self.0.address_unspent(address_type, address_bytes.into());
        let rows = rows.map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(k, v)| AddressUnspent {
                address_type: k.address_type,
                address_bytes: *k.address_bytes.as_bytes(),
                txid: k.tx_hash,
                tx_index: k.tx_index,
                amount: v.amount,
                script: v.tx_script,
                block_height: v.block_height,
            })
            .collect())
    }
}

/// `node.timestamp_index`.
struct NodeTimestamps(TimestampIndexHandle);

impl TimestampIndexView for NodeTimestamps {
    fn block_until_synced(&self) -> bool {
        self.0.block_until_synced()
    }

    fn best_height(&self) -> u32 {
        self.0.summary().best_block_height
    }

    fn block_hashes(&self, high: u32, low: u32) -> Result<Vec<BlockHash>, String> {
        self.0.block_hashes(high, low).map_err(|e| e.to_string())
    }
}

/// [`CarrierSource`] for `getchainlockbyheight` on a fixed `tip`: its ancestors and their
/// entries off V, which never change for a resident entry (Core's `GetAncestor` without
/// `cs_main`); each carrier's position in a V query turn of its own (Core's
/// `WITH_LOCK(cs_main, pindex->GetBlockPos())`); then the read from the slot's block files, which
/// logs its own failure line. A position V no longer answers sets `v_gone`. A carrier `memos`
/// holds takes neither.
struct NodeCarriers<'a> {
    chain: &'a ChainHandle,
    tip: BlockId,
    files: Option<&'a (dyn BlockFiles + Sync)>,
    v_gone: &'a Cell<bool>,
    memos: &'a ProofMemos,
}

impl NodeCarriers<'_> {
    // Core: node/blockstorage.cpp:833-846 ReadBlockFromDisk(pindex)
    fn read(&self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        let id = carrier.id;
        let read = self.chain.query(move |q| q.chain.reader().entry(id).map(|e| block_pos(&e)));
        let Ok(pos) = read.recv() else {
            self.v_gone.set(true);
            return Err(HistoricalClError::Unavailable);
        };
        let block = pos.zip(self.files).and_then(|(pos, files)| {
            let read = files.read_block(pos, &carrier.hash);
            read.inspect_err(|e| tracing::error!("{e}")).ok()
        });
        load_carrier(block.as_deref(), carrier.height)
    }
}

impl CarrierSource for NodeCarriers<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        let reader = self.chain.reader();
        let id = reader.ancestor(self.tip, u32::try_from(height).ok()?)?;
        Some(Carrier {
            height,
            hash: reader.entry(id)?.hash,
            id,
        })
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        self.memos.carrier(&carrier.hash, || self.read(carrier))
    }

    fn interrupted(&self) -> bool {
        self.chain.shutdown_requested()
    }
}

/// The server's text for a V that answers no more (RP1a D9).
fn aborted() -> String {
    dashd_rpc::blockchain::ABORTED.into()
}

// Core: rpc/quorums.cpp:1244-1256; deploymentstatus.h:14-18; bls/bls.h:100-122, :149-161
fn cl_read_scheme(
    sig: &[u8; 96],
    block_height: Option<u32>,
    v19: u32,
    mut readable: impl FnMut(&[u8; 96], bool) -> bool,
) -> Option<BlsCtx> {
    let tries: &[bool] = match block_height {
        Some(h) if u64::from(h) + 1 >= u64::from(v19) => &[false],
        Some(_) => &[true],
        None => &[false, true],
    };
    tries.iter().copied().find(|&legacy| readable(sig, legacy)).map(BlsCtx::from_legacy)
}

// Core: rpc/quorums.cpp:658-668; llmq/quorumsman.cpp:803-947
fn verify_latest_quorums<V: QuorumScanView<Error: std::fmt::Display> + ?Sized>(
    p: &ChainSetup,
    view: &V,
    check: BlsCtx,
    (t, dkg, h): (LlmqType, i32, i32),
    (id, msg): (&[u8; 32], &[u8; 32]),
    sig: &BlsSigValue,
) -> Result<bool, ClVerifyError> {
    for off in [0, dkg] {
        match locks::verify_recovered_sig(p, view, check, t, h, off, id, msg, sig) {
            Ok(_) => return Ok(true),
            Err(LockError::Rejected(_)) => {}
            Err(e) => return Err(ClVerifyError::Failed(e.to_string())),
        }
    }
    Ok(false)
}

/// `getchainlockbyheight` on `chain`: the tip and V20's height in one V query turn, then
/// [`chainlock_lookup`] over [`NodeCarriers`] on that tip, the carrier's active-chain membership
/// in a last turn, and `Signed()` under the published, committed scheme.
// Core: rpc/quorums.cpp:1433-1451
fn node_chainlock_by_height(
    chain: &ChainHandle,
    files: Option<&(dyn BlockFiles + Sync)>,
    memos: &ProofMemos,
    height: i32,
) -> Result<HistoricalChainLock, ClLookupError> {
    let tip = chain.query(|q| {
        let (tip, _) = q.chain.private_tip()?;
        let v20 = q.chain.params().consensus.deployment_height(BuriedDeployment::V20);
        Some((tip, v20.to_u32()))
    });
    let (tip, v20) = tip
        .recv()
        .map_err(|_| ClLookupError::Failed(aborted()))?
        .ok_or_else(|| ClLookupError::Failed("Internal bug detected: tip != nullptr".into()))?;
    let v_gone = Cell::new(false);
    let source = NodeCarriers {
        chain,
        tip: tip.id,
        files,
        v_gone: &v_gone,
        memos,
    };
    let still_active =
        |carrier| chain.query(move |q| q.chain.active_contains_private(carrier)).recv().ok();
    let signed = |found: &HistoricalCl| found.signed(chain.view().bls, Some(memos));
    chainlock_lookup(height, tip.height, v20, source, &v_gone, still_active, signed)
}

/// `getchainlockbyheight` after its tip read: `Find(height, height)` over `source` on a tip at
/// `tip_height`, the server's abort if V stopped answering during it (`v_gone`); then the found
/// carrier's `still_active` (`None` when V answers no more); then `signed`, Core's `Signed()`.
// Core: rpc/quorums.cpp:1437-1454
fn chainlock_lookup(
    height: i32,
    tip_height: u32,
    v20_height: u32,
    source: impl CarrierSource,
    v_gone: &Cell<bool>,
    still_active: impl FnOnce(BlockId) -> Option<bool>,
    signed: impl FnOnce(&HistoricalCl) -> Result<[u8; 96], HistoricalClError>,
) -> Result<HistoricalChainLock, ClLookupError> {
    let failed = |e: HistoricalClError| ClLookupError::Failed(e.to_string());
    let as_int = |h: u32| i32::try_from(h).unwrap_or(i32::MAX);
    let mut reader = CoinbaseClReader::new(as_int(tip_height), as_int(v20_height), source);
    let found = reader.find(height, height);
    if v_gone.get() {
        return Err(ClLookupError::Failed(aborted()));
    }
    let found = found.map_err(failed)?.ok_or(ClLookupError::NotFound)?;
    match still_active(found.carrier.id) {
        Some(true) => {}
        Some(false) => return Err(ClLookupError::ChainChanged),
        None => return Err(ClLookupError::Failed(aborted())),
    }
    let signature = signed(&found).map_err(failed)?;
    Ok(HistoricalChainLock {
        block_hash: found.block_hash,
        signature,
        carrier_height: u32::try_from(found.carrier.height).expect("a carrier is above genesis"),
    })
}

/// `getassetunlockstatuses`' reads in one V turn, in Core's order: the tip; with `height`, its
/// range check against that tip and the pool after the active block there; without, the
/// ChainLock block ([`cl_block`]), its pool, then the tip's unless the ChainLock block is the tip.
///
/// The best ChainLock is V's `q.cl.best`, Core's `bestChainLock` as `GetBestChainLock` returns
/// it, and nothing else. While it is null (no lock seen yet), this takes Core's own path, the tip
/// coinbase's ChainLock; no best lock is derived from that coinbase lock or any other source.
// Core: rpc/rawtransaction.cpp:827-876; v24.0.2 chainlock/chainlock.cpp:37-41
fn unlock_pools(q: &ChainQuery<'_>, height: Option<i32>) -> Result<UnlockPools, PoolsError> {
    let (tip, _) = q.chain.private_tip().ok_or(PoolsError::NoTip)?;
    let pool = |at| -> Result<IndexSet, PoolsError> {
        let indexes = match q.credit_pool_indexes(at) {
            Ok(Ok(indexes)) => indexes,
            Ok(Err(pool)) => return Err(PoolsError::Failed(pool.to_string())),
            Err(store) => return Err(PoolsError::Failed(store.to_string())),
        };
        Ok(Box::new(move |index| indexes.contains(index)))
    };
    if let Some(height) = height {
        let at = u32::try_from(height)
            .ok()
            .filter(|h| *h <= tip.height)
            .and_then(|h| q.chain.ancestor_private(h))
            .ok_or(PoolsError::OutOfRange)?;
        return Ok(UnlockPools {
            cl: Some(pool(at)?),
            tip: None,
        });
    }
    let coinbase = || q.coinbase_chainlock_at(tip.id, q.bls());
    let ancestor = |h| q.chain.ancestor_private(h);
    let cl = cl_block(q.cl.best.as_deref(), coinbase, &tip, ancestor)
        .map_err(|e| PoolsError::Failed(e.to_string()))?;
    Ok(UnlockPools {
        cl: cl.map(pool).transpose()?,
        tip: (cl != Some(tip.id)).then(|| pool(tip.id)).transpose()?,
    })
}

/// `pBlockIndexBestCL`: with a non-null best ChainLock, the tip's ancestor at its height (none
/// above the tip; never by its hash, so a lock on another branch names the active block at its
/// height), with no fallback; only without one, or with Core's null lock, the ancestor
/// `tip - diff - 1` of the tip coinbase's ChainLock, whose block `coinbase_diff` reads; else none.
// Core: rpc/rawtransaction.cpp:851-864
fn cl_block<E>(
    best: Option<&ChainLockSig>,
    coinbase_diff: impl FnOnce() -> Result<Option<u32>, E>,
    tip: &BlockRef,
    ancestor: impl Fn(u32) -> Option<BlockId>,
) -> Result<Option<BlockId>, E> {
    if let Some(best) = best.filter(|b| !b.is_null()) {
        return Ok(u32::try_from(best.height).ok().and_then(&ancestor));
    }
    let signed = coinbase_diff()?.and_then(|diff| tip.height.checked_sub(diff.checked_add(1)?));
    Ok(signed.and_then(ancestor))
}

/// `getassetunlockstatuses`' mempool: the node's pool under one short read lock, off V, as
/// Core's `GetAssetUnlockTxidsByIndex` under `mempool.cs`; empty before step 7 attaches it.
// Core: rpc/rawtransaction.cpp:889, txmempool.cpp:827-836 at v24.0.0
impl AssetUnlockMempool for ChainSlot {
    fn txids_by_index(&self, index: u64) -> Vec<TxHash> {
        let pool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        pool.map_or_else(Vec::new, |pool| {
            (&**pool.pool() as &dyn MempoolHandle).read(|r| r.asset_unlock_txids_by_index(index))
        })
    }
}

/// The commands' InstantSend reads: `IsLocked`, `GetInstantSendLockCount` and
/// `GetInstantSendLockByTxid`, none before the load attaches the manager. A failed `IsLocked` or
/// `GetInstantSendLockByTxid` read throws as Core's store read does. A failed count answers 0,
/// where Core's iterator counts up to the fault (AD-LK1b-IN-1).
// Core: v24.0.2 src/rpc/mempool.cpp:311, :672; src/rpc/rawtransaction.cpp:163, :892-893;
// Core: v24.0.6 src/rpc/rawtransaction.cpp:613-693; src/rpc/server_util.cpp:126-132;
// Core: v24.0.6 src/instantsend/instantsend.cpp:427-434; src/instantsend/db.cpp:242-303
impl IsLockView for ChainSlot {
    fn is_locked(&self, txid: &TxHash) -> Result<bool, IsReadFailed> {
        let Some(isman) = self.isman().clone() else {
            return Ok(false);
        };
        isman
            .is_locked(txid)
            .map_err(|e| IsReadFailed(crate::instantsend::read_thrown(&e).what.into_owned()))
    }
    fn lock_count(&self) -> usize {
        let Some(isman) = self.isman().clone() else {
            return 0;
        };
        isman.instant_send_lock_count().unwrap_or_else(|e| {
            tracing::error!(target: "instantsend", "GetInstantSendLockCount: {e}");
            0
        })
    }
    fn has_manager(&self) -> bool {
        self.isman().is_some()
    }
    fn lock_by_txid(&self, txid: &TxHash) -> Result<Option<IsdLock>, IsReadFailed> {
        let Some(isman) = self.isman().clone() else {
            return Ok(None);
        };
        isman
            .get_instant_send_lock_by_txid(txid)
            .map_err(|e| IsReadFailed(crate::instantsend::read_thrown(&e).what.into_owned()))
    }
}

/// `gettxout`'s read of V's coins cache, over its engine: `GetCoin`, which caches the coin it
/// reads, and `GetBestBlock`. It runs in a V query turn: the cache is V's leaf (CH3a D50), and
/// between commands V holds no view of it.
pub(crate) type CoinsRead =
    Arc<dyn Fn(&OutPoint) -> Result<(Option<Coin>, BlockRef), Aborted> + Send + Sync>;

/// [`CoinsRead`] over the coins cache V was given. Every holder of the cell locks it on V's
/// thread, so in a V turn the lock is free; only a poisoned cell (a panicked V) fails it.
pub(crate) fn coins_read<E: KvEngine + 'static>(cell: Arc<Mutex<CoinsCache<E>>>) -> CoinsRead {
    Arc::new(move |out| {
        let mut coins = cell.try_lock().map_err(|e| {
            debug_assert!(
                !matches!(e, std::sync::TryLockError::WouldBlock),
                "the coins cache is held outside V's turn"
            );
            Aborted
        })?;
        let coin = coins.fetch(&OutPointKey::new(out)).map_err(|_| Aborted)?;
        let coin = coin.map(|c| c.to_coin());
        Ok((coin, coins.best_block().ok_or(Aborted)?))
    })
}

impl ChainSlot {
    /// The node's block assembler while the chain is attached.
    pub(crate) fn miner(&self) -> Option<Arc<ChainTemplateSource>> {
        self.slot().as_ref()?.miner.clone()
    }
}

/// The `generate*` commands over dashd-mining (PLAN-RP1a §2.2): its one source per node, and V
/// for `generateblock`'s own `TestBlockValidity`. A slot detached by shutdown answers as Core's
/// null `chainman`, and a grind it interrupts as `ShutdownRequested()`.
impl Miner for ChainSlot {
    fn create_new_block(
        &self,
        coinbase_script: &[u8],
        use_mempool: bool,
    ) -> Result<Block, TemplateRefusal> {
        let source = self.miner().ok_or(TemplateRefusal::NoChain)?;
        let txs = if use_mempool {
            TemplateTxs::Mempool
        } else {
            TemplateTxs::None
        };
        match source.create_new_block(coinbase_script, txs) {
            Ok(template) => Ok(template.block),
            Err(
                e @ TemplateError::NotReady {
                    ..
                },
            ) => Err(TemplateRefusal::NotReady(e.to_string())),
            Err(TemplateError::Failed(msg)) => Err(TemplateRefusal::Failed(msg)),
            Err(TemplateError::NoChain) => Err(TemplateRefusal::NoChain),
        }
    }

    fn grind(&self, block: &mut Block, max_tries: &mut u64, shutdown: &dyn Fn() -> bool) -> Grind {
        let Some(source) = self.miner() else {
            return Grind::Shutdown;
        };
        let pow = source.pow().expect("the source built the template from these parameters");
        match dashd_mining::grind(block, pow, max_tries, shutdown) {
            dashd_mining::Grind::Found => Grind::Found,
            dashd_mining::Grind::NonceExhausted => Grind::NonceExhausted,
            dashd_mining::Grind::OutOfTries => Grind::OutOfTries,
            dashd_mining::Grind::Shutdown => Grind::Shutdown,
        }
    }

    // Core: rpc/mining.cpp:388-399, validation.cpp:4929-4974
    fn test_block_validity(&self, block: Arc<Block>) -> BlockCheck {
        let Some(chain) = self.slot().as_ref().map(|w| w.chain.clone()) else {
            return BlockCheck::NoChain;
        };
        match chain.test_block_validity(block, false, false).recv() {
            Ok(Ok(BlockState::Valid)) => BlockCheck::Valid,
            Ok(Ok(BlockState::Invalid(e))) => BlockCheck::Invalid(e.reject_reason().to_owned()),
            // `state.Error(msg)` sets the reject reason to `msg`.
            Ok(Ok(BlockState::Error(msg))) => BlockCheck::Invalid(msg),
            Ok(Err(NotTested::NotBestPrev)) => BlockCheck::TipMoved,
            // The duplicate answers are `getblocktemplate`'s lookup's, which this call skips.
            Ok(Err(other)) => BlockCheck::NotTested(other.to_string()),
            Err(_) => BlockCheck::NoChain,
        }
    }

    /// The attached pool under one short read lock, off V; none before step 7 attaches it.
    fn mempool_tx(&self, txid: &TxHash) -> Option<Arc<dash_consensus::Tx>> {
        let pool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
        (&**pool.pool() as &dyn MempoolHandle).read(|r| r.get(txid))
    }
}

/// `CMNHFManager::GetForBlock`'s exception as `getdeploymentinfo` answers it, its text as a
/// runtime error: Core's "MNHF signals unavailable for block <hash>" for a block with none
/// stored, the store's for a store fault, which the store has reported as it tripped the node's
/// latch.
// Core: evo/mnhftx.cpp:286-290 (dashpay/dash#8098)
fn get_for_block_error(e: &GetForBlockError) -> DeploymentError {
    DeploymentError::Store(e.to_string())
}

/// `getdeploymentinfo`'s refusal of a block other than genesis that is not valid to
/// `BLOCK_VALID_SCRIPTS`, as `RPC_MISC_ERROR`.
// Core: rpc/blockchain.cpp:1723-1726 (dashpay/dash#8098)
const UNVALIDATED_BLOCK: &str = "MNHF signals unavailable for an invalid or unvalidated block";

/// A read of `getdeploymentinfo`'s own versionbits walk, which throws as the stage's would
/// (BL-683): V's source carries `GetForBlock`'s error.
fn walk_error(e: &EhfReadError) -> DeploymentError {
    e.downcast_ref::<GetForBlockError>()
        .map_or_else(|| DeploymentError::Store(e.to_string()), get_for_block_error)
}

/// `IsBlockPruned`: the node has pruned, and `e` had transactions but no longer has their data.
// Core: node/blockstorage.cpp:443-447
fn is_block_pruned(have_pruned: bool, e: &EntryView) -> bool {
    have_pruned && !e.status.has(Status::HAVE_DATA) && e.n_tx > 0
}

pub(crate) fn published_chainlock(chain: &ChainHandle) -> Option<BestChainLock> {
    let view = chain.view();
    let clsig = view.best_chainlock()?;
    Some(BestChainLock {
        height: clsig.height,
        block_hash: clsig.block_hash,
        sig: clsig.sig_bytes(view.bls),
        known_block: chain.reader().lookup(&clsig.block_hash).is_some(),
    })
}

/// Core's `GetBlockPos`: the entry's data position, or the null position unless it has its data.
pub(crate) fn block_pos(e: &EntryView) -> FlatFilePos {
    match e.file {
        Some(file) if e.status.has(Status::HAVE_DATA) => FlatFilePos {
            file,
            pos: e.data_pos,
        },
        _ => FlatFilePos {
            file: -1,
            pos: 0,
        },
    }
}

/// `CChain::Next` from `e` on V's active chain, read in `q`'s V turn: the entries after it, so
/// that the walk holds at most `count`; none when `e` is off the active chain.
// Core: chain.h CChain::Next
fn active_successors(q: &ChainQuery<'_>, e: &EntryView, count: u32) -> Option<Vec<EntryView>> {
    if !q.chain.active_contains_private(e.id) {
        return Some(Vec::new());
    }
    let reader = q.chain.reader();
    let (tip, _) = q.chain.private_tip()?;
    let last = tip.height.min(e.height.saturating_add(count.saturating_sub(1)));
    (e.height + 1..=last).map(|height| reader.entry(q.chain.ancestor_private(height)?)).collect()
}

/// `blockheaderToJSON(Tip(), pindex)`'s facts of `e`, read in `q`'s V turn.
// Core: rpc/blockchain.cpp:137-166 blockheaderToJSON
fn header_facts(q: &ChainQuery<'_>, e: &EntryView) -> Option<HeaderFacts> {
    let reader = q.chain.reader();
    let (tip, _) = q.chain.private_tip()?;
    let (confirmations, next) = if q.chain.active_contains_private(e.id) {
        let next = (e.height < tip.height)
            .then(|| q.chain.ancestor_private(e.height + 1))
            .flatten()
            .and_then(|id| reader.entry(id))
            .map(|n| n.hash);
        let depth = i32::try_from(tip.height - e.height + 1).expect("a depth fits");
        (depth, next)
    } else {
        (-1, None)
    };
    Some(HeaderFacts {
        confirmations,
        next,
        ..facts_of(e, matches!(q.chain.has_chainlock(e.height, &e.hash), Ok(true)))
    })
}

/// The facts of a block off the active chain.
fn facts_of(e: &EntryView, chainlock: bool) -> HeaderFacts {
    HeaderFacts {
        hash: e.hash,
        header: e.header,
        height: e.height,
        confirmations: -1,
        median_time_past: e.mtp,
        chain_work: format!("{:064x}", e.chain_work),
        n_tx: e.n_tx,
        next: None,
        chainlock,
    }
}

/// The writing side of [`ChainSlot`]: V's handle and the signals `submitblock`'s catcher
/// registers on.
#[derive(Clone)]
struct Writer {
    chain: ChainHandle,
    signals: ValidationSignals,
    /// As [`ChainSlot`]'s.
    active_tips: Weak<ActiveTipListener>,
    /// `-prune`'s mode: Core's `IsPruneMode()` and `getblockchaininfo`'s automatic pruning.
    prune: Prune,
    /// As [`ChainSlot`]'s.
    server: Weak<RpcServer>,
    /// `getblock`'s `ReadBlockFromDisk`: the block files only, no cache of connected blocks
    /// (DEC-606); `None` in tests without files, where every read fails.
    files: Option<Arc<dyn BlockFiles + Sync>>,
    /// The node's one `ChainTemplateSource` (MN0 r1: its stats stand in for Core's statics).
    miner: Option<Arc<ChainTemplateSource>>,
    /// V's coins cache; `None` in tests without one, where every read fails.
    coins: Option<CoinsRead>,
    /// `getblocktemplate`'s engine over `miner`, from step 7.
    gbt: Option<Arc<GbtEngine>>,
    /// `RpcSign`'s chain parameters and signing runtime, read from `ChainSlot::sign`.
    llmq: Option<(Arc<ChainSetup>, Weak<dyn QuorumSigning>)>,
    /// `submitchainlock`'s intake, read from `ChainSlot::cl_intake`.
    cl_intake: Option<(crate::locks::SharedHandler, Arc<Shared>)>,
    /// Read from `ChainSlot::wallets`.
    wallets: Option<Arc<dyn WalletLoader>>,
    /// Read from `ChainSlot::indexes`.
    indexes: Option<IndexFeeds>,
    /// `getmininginfo`'s pool, read from `ChainSlot::mempool`.
    mempool: Option<Arc<NodeMempool>>,
    /// SPORK_19 for [`Writer::published_facts`], read from `ChainSlot::sporks`.
    sporks: Weak<SporkManager>,
    /// As [`ChainSlot`]'s.
    proof_memos: Arc<ProofMemos>,
}

/// `ParseHashOrHeight`'s block: the entry and its `pprev` hash.
fn txout_block(reader: &ChainReader, id: BlockId) -> Option<TxOutBlock> {
    let entry = reader.entry(id)?;
    let prev = entry.prev.and_then(|prev| reader.entry(prev)).map(|prev| prev.hash);
    Some(TxOutBlock {
        hash: entry.hash,
        height: entry.height,
        prev,
    })
}

impl Writer {
    /// [`header_facts`] of an active block from the published view, with no turn on V, where
    /// every caller would wait for one thread. `None` for a block the view does not have on its
    /// active chain: V's own chain can be ahead of the view, and answers then.
    fn published_facts(&self, e: &EntryView) -> Option<HeaderFacts> {
        self.published_headers(e, 1)?.pop()
    }

    /// [`Self::published_facts`] of `first` and of its successors on the active chain, at most
    /// `count` blocks (never 0), all from one view.
    fn published_headers(&self, first: &EntryView, count: usize) -> Option<Vec<HeaderFacts>> {
        use dash_chain::SporkView as _;

        let sporks = self.sporks.upgrade()?;
        let (view, reader) = (self.chain.view(), self.chain.reader());
        let snap = &view.snap;
        let chainlocks_enabled = sporks.chainlocks_enabled();
        if snap.active.at(first.height) != Some(first.id) {
            return None;
        }
        let tip = i32::try_from(snap.tip.tip_height).ok()?;
        let handle = self.chain.view_handle();
        let ancestor_hash = floor_ancestor_hash(&handle);
        let mut headers = Vec::new();
        let mut at = Some(*first);
        while let Some(e) = at.take_if(|_| headers.len() < count) {
            let height = i32::try_from(e.height).ok()?;
            at = snap.active.at(e.height + 1).and_then(|id| reader.entry(id));
            let chainlock =
                has_chain_lock(chainlocks_enabled, snap.cl_floor, height, &e.hash, &ancestor_hash);
            headers.push(HeaderFacts {
                confirmations: tip - height + 1,
                next: at.as_ref().map(|next| next.hash),
                ..facts_of(&e, chainlock)
            });
        }
        Some(headers)
    }

    /// [`Self::published_headers`] from the block `hash`.
    fn published_from(&self, hash: &BlockHash, count: usize) -> Option<Vec<HeaderFacts>> {
        let reader = self.chain.reader();
        self.published_headers(&reader.entry(reader.lookup(hash)?)?, count)
    }

    fn txout_at(
        &self,
        pick: impl FnOnce(&ChainQuery<'_>) -> Option<BlockId> + Send + 'static,
    ) -> Option<TxOutBlock> {
        self.chain.query(move |q| txout_block(&q.chain.reader(), pick(q)?)).recv().ok().flatten()
    }

    /// `getblock`'s lookup, facts and `IsBlockPruned` in one V query turn: the facts, the
    /// position the turn saw and the slot's own block files.
    // Core: rpc/blockchain.cpp:786-804 GetBlockChecked; node/blockstorage.cpp:443-447
    fn locate_block(&self, hash: BlockHash) -> Result<Located<'_>, BlockReadError> {
        let reader = self.chain.reader();
        let entry = reader.lookup(&hash).and_then(|id| reader.entry(id));
        let entry = entry.ok_or(BlockReadError::NotFound)?;
        if entry.status.has(Status::HAVE_DATA)
            && let Some(facts) = self.published_facts(&entry)
        {
            let files = self.files.as_deref().ok_or(BlockReadError::NotOnDisk)?;
            return Ok((facts, block_pos(&entry), files));
        }
        let looked = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let e = reader.entry(reader.lookup(&hash)?)?;
            let pruned = is_block_pruned(q.have_pruned, &e);
            Some((header_facts(q, &e)?, pruned, block_pos(&e)))
        });
        let (facts, pruned, pos) = looked.recv().ok().flatten().ok_or(BlockReadError::NotFound)?;
        if pruned {
            return Err(BlockReadError::Pruned);
        }
        let files = self.files.as_deref().ok_or(BlockReadError::NotOnDisk)?;
        Ok((facts, pos, files))
    }

    // Departure from Core: no evo tip gives RPC_MISC_ERROR "the active tip is not available"
    // instead of a verdict (NodeClVerify::verify -> require_tip).
    fn verify_cl(&self, p: &Arc<ChainSetup>, cl: &ClRead<ClSig>) -> Result<ClVerdict, String> {
        let v = crate::locks::NodeClVerify::new(Arc::clone(p), self.chain.clone());
        match v.verify(cl) {
            x @ (ClVerdict::Valid | ClVerdict::NoQuorum | ClVerdict::Invalid) => Ok(x),
            ClVerdict::Stopped => Err(aborted()),
            ClVerdict::Unavailable(t) | ClVerdict::Corrupt(t) => Err(t),
        }
    }
}

/// [`Writer::locate_block`]'s facts, position and block files.
type Located<'a> = (HeaderFacts, FlatFilePos, &'a (dyn BlockFiles + Sync));

/// A failed block read: the reader's own line (`ReadBlockFromDisk`'s, with its hash-mismatch
/// line), then `getblock`'s error.
pub(crate) fn not_on_disk(e: String) -> BlockReadError {
    tracing::error!("{e}");
    BlockReadError::NotOnDisk
}

impl Chainman for Writer {
    fn blocks_imported(&self) -> bool {
        self.chain.loading().reindex()
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:520 (getblockfrompeer)
    /// One class R turn: V's prune mode, which is `-prune`'s from VerifyLoaded on, and its active
    /// tip's height, as Core reads `ActiveTip()` under the chain lock.
    fn prune_tip(&self) -> Option<i32> {
        let tip = self.chain.query(|q| {
            let (tip, _) = q.chain.private_tip().filter(|_| q.prune_mode)?;
            i32::try_from(tip.height).ok()
        });
        tip.recv().ok().flatten()
    }

    fn prune_mode(&self) -> bool {
        self.prune.enabled()
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:1092-1113; src/chain.cpp:72-78 FindEarliestAtLeast
    /// One class R turn on V's active chain. `FindEarliestAtLeast` is a binary search for the
    /// first height whose `nTimeMax` reaches `time`, which never falls along the chain.
    fn prune_window(&self, time: Option<i64>) -> Option<PruneWindow> {
        let window = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let (tip, _) = q.chain.private_tip()?;
            let policy = q.chain.params().policy;
            let earliest = match time {
                None => None,
                Some(time) => {
                    let (mut low, mut high) = (0, tip.height + 1);
                    while low < high {
                        let mid = low + (high - low) / 2;
                        let e = reader.entry(reader.ancestor(tip.id, mid)?)?;
                        if i64::from(e.time_max) < time {
                            low = mid + 1;
                        } else {
                            high = mid;
                        }
                    }
                    (low <= tip.height).then_some(low)
                }
            };
            Some(PruneWindow {
                height: tip.height,
                prune_after_height: policy.prune_after_height,
                min_blocks_to_keep: policy.min_blocks_to_keep,
                earliest,
            })
        });
        window.recv().ok().flatten()
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:1128-1132
    /// V's reply comes once the prune's files are cleared and unlinked; the first stored block
    /// below V's active tip is read in the class R turn after it.
    fn prune_block_files_manual(&self, height: u32) -> Option<u32> {
        self.chain.prune_block_files_manual(height).recv().ok()?;
        let first = self.chain.query(|q| {
            let (tip, _) = q.chain.private_tip()?;
            Some(q.first_stored_block(tip.id)?.height)
        });
        first.recv().ok().flatten()
    }

    /// The live entry's status: Core's read under `cs_main`, which may be ahead of the
    /// published view's.
    fn lookup_block_index(&self, hash: &BlockHash) -> Option<IndexStatus> {
        let reader = self.chain.reader();
        let entry = reader.entry(reader.lookup(hash)?)?;
        let status = entry.status;
        Some(IndexStatus {
            valid_scripts: status.is_valid(Status::VALID_SCRIPTS),
            failed: status.has(Status::FAILED_MASK),
            have_data: status.has(Status::HAVE_DATA),
            height: entry.height,
        })
    }

    /// V replies after the block's `ActivateBestChain`, and calls `BlockChecked` synchronously
    /// before it, so the catcher has seen every check of the block by the reply. A V that stops
    /// on an `AbortNode` drops the reply: neither accepted nor written now, which leaves the
    /// answer to the catcher, as Core's `false` return does. A failed block write is
    /// `AbortNode(state, ...)`: V sends its `BlockChecked(Error)` before it stops, so the answer is
    /// Core's -25 "System error: ..." (BL-279, validation.cpp:4849-4850, :4896-4897).
    fn process_new_block(
        &self,
        block: Arc<Block>,
        force_processing: bool,
        catcher: &Arc<StateCatcher>,
    ) -> ProcessedBlock {
        let result = {
            let _registered = Registered::new(&self.signals, Catcher(Arc::clone(catcher)));
            self.chain.process_block(block, force_processing, None, true).recv()
        };
        // A no-wait task's wait fails at once: the catcher would be gone before V ran.
        debug_assert!(!matches!(result, Err(WaitError::WaitOnVFromNoWaitTask)), "an RPC worker");
        result.map_or(
            ProcessedBlock {
                accepted: false,
                new_block: false,
                thrown: None,
            },
            |r| ProcessedBlock {
                accepted: r.accepted,
                new_block: r.new_block,
                thrown: r.thrown,
            },
        )
    }

    /// One class R turn: V's live index and private active chain, as Core's `cs_main` scope.
    /// Nothing in the turn panics: an index that cannot answer (no tip, a missing entry) gives
    /// no tips rather than stopping V.
    fn chain_tips(&self) -> Vec<ChainTipInfo> {
        let tips = self.chain.query(|q| {
            let reader = q.chain.reader();
            let Ok(tips) = q.chain.chain_tips_with(&|id| q.idx.have_txs_downloaded(id)) else {
                return Vec::new();
            };
            tips.into_iter()
                .filter_map(|t| {
                    Some(ChainTipInfo {
                        height: t.height,
                        hash: t.hash,
                        bits: reader.entry(t.id)?.header.bits(),
                        chain_work: format!("{:064x}", t.chain_work),
                        branchlen: t.branchlen,
                        fork_point: reader.entry(t.fork_point)?.hash,
                        status: t.status.as_str(),
                    })
                })
                .collect()
        });
        tips.recv().unwrap_or_default()
    }

    /// The published view's, or one class R turn as [`Self::chain_tips`].
    // Core: rpc/blockchain.cpp:99-108 ComputeNextBlockAndDepth, :136-166 blockheaderToJSON
    fn header_facts(&self, hash: &BlockHash) -> Option<HeaderFacts> {
        let reader = self.chain.reader();
        let entry = reader.entry(reader.lookup(hash)?)?;
        if let Some(facts) = self.published_facts(&entry) {
            return Some(facts);
        }
        let hash = *hash;
        let facts = self.chain.query(move |q| {
            let reader = q.chain.reader();
            header_facts(q, &reader.entry(reader.lookup(&hash)?)?)
        });
        facts.recv().ok().flatten()
    }

    /// [`Writer::locate_block`]'s V query turn, then the read from the slot's own block files at
    /// the position the turn saw. A failed read logs the reader's own line.
    // Core: rpc/blockchain.cpp:1035-1051, :786-804 GetBlockChecked; node/blockstorage.cpp:443-447
    // IsBlockPruned, :833-846 ReadBlockFromDisk(pindex)
    fn read_block(&self, hash: &BlockHash) -> Result<(HeaderFacts, Arc<Block>), BlockReadError> {
        let (facts, pos, files) = self.locate_block(*hash)?;
        let read = files.read_block(pos, hash);
        read.map(|block| (facts, block)).map_err(not_on_disk)
    }

    /// [`Self::read_block`]'s V query turn, then the block files' read at the position the turn
    /// saw, answering the stored bytes the block decoded from.
    // Core: v24.0.3 src/rest.cpp:323-343
    fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError> {
        let (_, pos, files) = self.locate_block(*hash)?;
        let read = files.read_block_bytes(pos, hash);
        read.map_err(not_on_disk)
    }

    /// `hash`'s entry and, while it is on the active chain, its successors there, at most `count`
    /// entries, each with its header facts: the published view's, or in one V query turn.
    // Core: v24.0.3 src/rest.cpp:244-262
    fn active_headers(&self, hash: &BlockHash, count: u32) -> Vec<HeaderFacts> {
        if let Some(headers) = self.published_from(hash, count as usize) {
            return headers;
        }
        let hash = *hash;
        let walk = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let e = reader.entry(reader.lookup(&hash)?)?;
            if !q.chain.active_contains_private(e.id) {
                return Some(Vec::new());
            }
            let next = active_successors(q, &e, count)?;
            std::iter::once(e).chain(next).map(|e| header_facts(q, &e)).collect()
        });
        walk.recv().ok().flatten().unwrap_or_default()
    }

    /// In one V query turn (Core holds `cs_main` for the whole walk): `hash`'s entry and its
    /// `IsBlockPruned`, and the positions of it and of its successors on the active chain, at most
    /// `count` blocks; none after it when it is off the active chain (`CChain::Next`). Then each
    /// block is read from the slot's block files, as [`Self::read_block`]'s, and matched with the
    /// one filter, which each match may update; a block with no match is skipped.
    // Core: rpc/blockchain.cpp:888-922 getmerkleblocks; merkleblock.cpp:30-72
    fn merkle_blocks(
        &self,
        filter: BloomFilterData,
        hash: &BlockHash,
        count: u32,
    ) -> Result<Vec<Vec<u8>>, BlockReadError> {
        use dash_types::codec::BaseCodec as _;

        let hash = *hash;
        let looked = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let e = reader.entry(reader.lookup(&hash)?)?;
            let pruned = is_block_pruned(q.have_pruned, &e);
            let next = active_successors(q, &e, count)?;
            let walk: Vec<_> =
                std::iter::once(e).chain(next).map(|e| (e.hash, block_pos(&e))).collect();
            Some((pruned, walk))
        });
        let (pruned, walk) = looked.recv().ok().flatten().ok_or(BlockReadError::NotFound)?;
        if pruned {
            return Err(BlockReadError::Pruned);
        }
        let files = self.files.as_ref().ok_or(BlockReadError::NotOnDisk)?;
        let mut filter = BloomFilter::from(dash_p2p_core::FilterLoad::new(
            filter.data,
            filter.hash_funcs,
            filter.tweak,
            filter.flags,
        ));
        let mut out = Vec::new();
        for (hash, pos) in walk {
            let read = files.read_block(pos, &hash);
            let block = read.map_err(not_on_disk)?;
            let (msg, matched) = merkle_block(&block, &mut filter);
            if matched.is_empty() {
                continue;
            }
            let mut wire = Vec::new();
            msg.encode(&mut wire);
            out.push(wire);
        }
        Ok(out)
    }

    /// `IsBlockPruned` and the undo position in one V query turn, then the read from the slot's
    /// own block files, as [`Self::read_block`]'s. A block the index doesn't have reads as
    /// unreadable (no caller asks for one).
    // Core: rpc/blockchain.cpp:182-184 blockToJSON, :806-827 GetUndoChecked;
    // node/blockstorage.cpp:539-575 UndoReadFromDisk
    fn read_undo(&self, hash: &BlockHash) -> Result<BlockUndo, UndoReadError> {
        use dash_chain::IndexAccess as _;

        let hash = *hash;
        let look = move |reader: &ChainReader, have_pruned| {
            let id = reader.lookup(&hash)?;
            let e = reader.entry(id)?;
            let pruned = is_block_pruned(have_pruned, &e);
            Some((pruned, reader.undo_pos(id), e.header.prev_hash()))
        };
        // Only a block without its data needs V's word on whether it was pruned.
        let looked = match look(self.chain.reader(), true) {
            Some((true, ..)) => {
                self.chain.query(move |q| look(&q.chain.reader(), q.have_pruned)).recv().ok()
            }
            looked => Some(looked),
        };
        let (pruned, pos, parent) = looked.flatten().ok_or(UndoReadError::Unreadable)?;
        if pruned {
            return Err(UndoReadError::Pruned);
        }
        // Core's GetUndoPos: the null position unless the entry has undo data.
        let Some(pos) = pos.filter(|pos| pos.file >= 0) else {
            tracing::error!("UndoReadFromDisk: no undo data available");
            return Err(UndoReadError::Unreadable);
        };
        let files = self.files.as_ref().ok_or(UndoReadError::Unreadable)?;
        let read = files.read_undo(pos, &parent);
        read.map_err(|e| {
            tracing::error!("{e}");
            UndoReadError::Unreadable
        })
    }

    /// `GetBlockSubsidy(block)` as connect reads it ([`block_subsidy_after`]), in one V query turn,
    /// under the miner's subsidy parameters (the node's one set); `None` without a miner.
    // Core: validation.cpp:1884-1889 GetBlockSubsidy
    fn block_subsidy(&self, hash: &BlockHash) -> Option<i64> {
        let miner = Arc::clone(self.miner.as_ref()?);
        let hash = *hash;
        let looked = self.chain.query(move |q| {
            let subsidy = miner.subsidy_params()?;
            let reader = q.chain.reader();
            let prev = reader.entry(reader.lookup(&hash)?)?.prev;
            block_subsidy_after(&reader, &q.deployments, prev, subsidy).ok()
        });
        looked.recv().ok().flatten()
    }

    fn verify_db(&self, level: i32, depth: i32) -> Option<bool> {
        let args = VerifyDbArgs {
            level,
            depth,
        };
        let result = self.chain.verify_db(args).recv().ok()?;
        Some(result == VerifyDbResult::Success)
    }

    fn invalidate_block(&self, hash: BlockHash) -> Result<(), BlockCommandError> {
        block_command(self.chain.invalidate_block(hash).recv())
    }

    fn reconsider_block(
        &self,
        hash: BlockHash,
        ignore_chainlocks: bool,
    ) -> Result<(), BlockCommandError> {
        block_command(self.chain.reconsider_block(hash, ignore_chainlocks).recv())
    }

    fn precious_block(&self, hash: BlockHash) -> Result<(), BlockCommandError> {
        block_command(self.chain.precious_block(hash).recv())
    }

    /// A barrier on V's signals queue. An RPC worker may wait, so the sync is never refused.
    ///
    /// Core's masternode duties and governance's tip work run in the queue's own callbacks. Here
    /// the callbacks post them, to the `am1-tip` worker and to V's marked lane, so the barrier
    /// goes through both. The indexes, which Core feeds from the queue, follow V on their own
    /// threads, so it waits for them too.
    // Core: v24.0.7 src/active/context.cpp:93-113; src/dsnotificationinterface.cpp:55-72
    fn sync_validation_queue(&self) {
        let synced = self.signals.sync(&mut Blocking);
        debug_assert!(!matches!(synced, Err(WaitError::WaitOnVFromNoWaitTask)), "an RPC worker");
        // The listener is let go before the wait: shutdown's join of the worker needs it dropped.
        let duties = self.active_tips.upgrade().map(|tips| tips.barrier());
        if let Some(duties) = duties {
            let _ = duties.recv();
        }
        let governance = {
            let _marked = NoWaitGuard::set();
            self.chain.query(|_| ())
        };
        let _ = governance.recv();
        if let Some(indexes) = &self.indexes {
            indexes.drain();
        }
        drain(self.wallets.as_deref());
    }

    /// A one-header batch from no peer, as Core's `ProcessNewBlockHeaders({h})`.
    // Core: rpc/mining.cpp:1094-1095
    fn process_new_block_header(&self, header: Header) -> ValidationState {
        let batch = HeaderBatch {
            hashes: vec![header.hash()],
            headers: vec![header],
        };
        match self.chain.process_headers(batch, None).recv() {
            Ok(HeadersResult {
                stop:
                    Some(HeaderStop::Invalid {
                        reject,
                        ..
                    }),
                ..
            }) => ValidationState::Invalid(reject),
            Ok(_) => ValidationState::Valid,
            Err(_) => ValidationState::Error(aborted()),
        }
    }

    /// One V query turn, as Core's `cs_main` scope and the reads after it: `m_chain.Tip()` or
    /// `m_chain[height]`, then [`ChainQuery::credit_pool_info`] for it, so the block, its pool
    /// and its window start are one state. A stopped chainstate answers no read.
    // Core: rpc/blockchain.cpp:1795-1810
    fn credit_pool_info(
        &self,
        height: Option<i32>,
    ) -> Result<CreditPoolFacts, CreditPoolReadError> {
        let read = self.chain.query(move |q| {
            let (tip, _) = q.chain.private_tip().ok_or(CreditPoolReadError::OutOfRange)?;
            let at = match height {
                None => tip.id,
                Some(h) => u32::try_from(h)
                    .ok()
                    .and_then(|h| q.chain.ancestor_private(h))
                    .ok_or(CreditPoolReadError::OutOfRange)?,
            };
            let e = q.chain.reader().entry(at).ok_or(CreditPoolReadError::OutOfRange)?;
            let info = match q.credit_pool_info(at) {
                Ok(Ok(info)) => info,
                Ok(Err(pool)) => return Err(CreditPoolReadError::Failed(pool.to_string())),
                // D59: a store fault where Core reads the block files.
                Err(store) => return Err(CreditPoolReadError::Failed(store.to_string())),
            };
            Ok(CreditPoolFacts {
                height: e.height,
                hash: e.hash,
                locked: info.pool.locked,
                current_limit: info.pool.current_limit,
                lately_unlocked: info.pool.lately_unlocked,
                window_blocks: info.window_blocks,
                window_start: info.window_start,
            })
        });
        read.recv().unwrap_or_else(|_| Err(CreditPoolReadError::Failed(aborted())))
    }

    /// [`node_chainlock_by_height`] over the slot's block files.
    fn chainlock_by_height(&self, height: i32) -> Result<HistoricalChainLock, ClLookupError> {
        node_chainlock_by_height(&self.chain, self.files.as_deref(), &self.proof_memos, height)
    }

    // Core: rpc/quorums.cpp:1244-1262; chainlock/clsig.cpp:253-261; llmq/quorumsman.cpp:803-947
    fn verify_chainlock(
        &self,
        height: i32,
        block_hash: &BlockHash,
        sig: &[u8; 96],
        block_height: Option<u32>,
    ) -> Result<bool, ClVerifyError> {
        // Before step 7c sets `llmq` the server answers only the init message, so no reachable
        // call meets `None` before Core's signature check.
        let (params, rt) = self.llmq.as_ref().ok_or(ClVerifyError::NoLlmq)?;
        let v19 = params.consensus.deployment_height(BuriedDeployment::V19).to_u32();
        let read = cl_read_scheme(sig, block_height, v19, recovered_sig_readable)
            .ok_or(ClVerifyError::BadSignature)?;
        rt.upgrade().ok_or(ClVerifyError::NoLlmq)?;
        let msg = ClSig::new(height, *block_hash, BlsSigBytes::from(*sig));
        let cl = ClRead {
            msg,
            read,
        };
        Ok(self.verify_cl(params, &cl).map_err(ClVerifyError::Failed)? == ClVerdict::Valid)
    }

    // Core: rpc/quorums.cpp:1345-1394; chainlock/handler.cpp:144
    fn submit_chainlock(
        &self,
        height: i32,
        block_hash: &BlockHash,
        sig: Option<&[u8; 96]>,
    ) -> Result<i32, dashd_rpc::blockchain::ClSubmitError> {
        use dashd_rpc::blockchain::ClSubmitError as E;
        let (params, rt) = self.llmq.as_ref().ok_or(E::NoLlmq)?;
        rt.upgrade().ok_or(E::NoLlmq)?;
        let best = self.chain.view().best_chainlock().map_or(-1, |cl| cl.height);
        if height <= best {
            return Ok(best);
        }
        let sig = sig.ok_or(E::BadSignatureFormat)?;
        let v19 = params.consensus.deployment_height(BuriedDeployment::V19).to_u32();
        let read =
            cl_read_scheme(sig, None, v19, recovered_sig_readable).ok_or(E::BadSignatureFormat)?;
        let cl = ClRead {
            msg: ClSig::new(height, *block_hash, BlsSigBytes::from(*sig)),
            read,
        };
        match self.verify_cl(params, &cl).map_err(E::Failed)? {
            ClVerdict::Valid => {}
            ClVerdict::NoQuorum => {
                let tip = self.active_tip().ok_or_else(|| E::Failed(aborted()))?;
                return Err(E::NoQuorum {
                    tip_height: i32::try_from(tip.height).expect("a height fits"),
                    tip_hash: tip.hash,
                });
            }
            _ => return Err(E::InvalidSignature),
        }
        let (handler, shared) = self.cl_intake.as_ref().ok_or(E::P2pDisabled)?;
        let schemes = locks::ClsigHashSchemes {
            read,
            write: self.chain.view().bls,
        };
        let hash = locks::clsig_hash(&cl.msg, schemes).ok_or(E::BadSignatureFormat)?;
        let relay = crate::locks::SharedRelay(Arc::clone(shared));
        handler.try_process_external(cl, &hash, &relay).map_err(|_| E::Failed(aborted()))?;
        Ok(self.chain.view().best_chainlock().map_or(-1, |cl| cl.height))
    }

    // Core: rpc/quorums.cpp:1327-1340, :658-668; llmq/quorumsman.cpp:803-947
    fn verify_islock(
        &self,
        sign_height: i32,
        id: &[u8; 32],
        txid: &TxHash,
        sig: &[u8; 96],
        block_height: u32,
    ) -> Result<bool, ClVerifyError> {
        let (params, rt) = self.llmq.as_ref().ok_or(ClVerifyError::NoLlmq)?;
        let c = &params.consensus;
        let v19 = c.deployment_height(BuriedDeployment::V19).to_u32();
        let read = cl_read_scheme(sig, Some(block_height), v19, |_, _| true).expect("block height");
        let SigRead::Valid(sig) = locks::read_lazy_sig(sig, read) else {
            return Err(ClVerifyError::BadSignature);
        };
        rt.upgrade().ok_or(ClVerifyError::NoLlmq)?;
        let fail = |e: &dyn std::fmt::Display| ClVerifyError::Failed(e.to_string());
        let t = c.llmq_type_dip0024_instant_send;
        let dkg = c.llmq(t).ok_or_else(|| fail(&format!("unknown LLMQ type {t:?}")))?.dkg_interval;
        let (p, dkg, id, msg) = (Arc::clone(params), i32::from(dkg), *id, *txid.as_bytes());
        // Departure from Core (DEC-3282): no evo tip gives RPC_MISC_ERROR "the active tip is not
        // available" instead of false.
        let reply = self.chain.on_v_built(move |on_v, query| {
            if query.evo_view().tip.is_none() {
                return Err(ClVerifyError::Failed("the active tip is not available".into()));
            }
            let view = NodeQuorumView::new(on_v, query, &p).map_err(|e| fail(&e))?;
            verify_latest_quorums(&p, &view, view.bls(), (t, dkg, sign_height), (&id, &msg), &sig)
        });
        match reply.recv() {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => Err(fail(&e)),
            Err(e) if e == WaitError::Disconnected && self.chain.query(|_| ()).recv().is_err() => {
                Err(ClVerifyError::Failed(aborted()))
            }
            Err(e) => Err(fail(&e)),
        }
    }

    /// Every read in one V query turn ([`unlock_pools`]), a state Core's separate reads can see.
    // Core: rpc/rawtransaction.cpp:827-876
    fn asset_unlock_pools(&self, height: Option<i32>) -> Result<UnlockPools, PoolsError> {
        let read = self.chain.query(move |q| unlock_pools(q, height));
        read.recv().unwrap_or_else(|_| Err(PoolsError::Failed(aborted())))
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:1238 ForceFlushStateToDisk
    fn force_flush(&self) -> Result<(), Aborted> {
        self.chain.flush(FlushStateMode::Always).recv().map_err(|_| Aborted)
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:116
    fn active_height(&self) -> i32 {
        let height = self
            .chain
            .query(|q| q.chain.private_tip().and_then(|(tip, _)| i32::try_from(tip.height).ok()));
        height.recv().ok().flatten().unwrap_or(-1)
    }

    fn active_tip(&self) -> Option<TxOutBlock> {
        self.txout_at(|q| Some(q.chain.private_tip()?.0.id))
    }

    fn active_block(&self, height: u32) -> Option<TxOutBlock> {
        self.txout_at(move |q| q.chain.ancestor_private(height))
    }

    // Core: v24.0.2 src/rpc/blockchain.cpp:110-123 (one cs_main)
    fn block_at_height(&self, height: u32) -> ActiveAtHeight {
        let read = self.chain.query(move |q| {
            let tip = q
                .chain
                .private_tip()
                .and_then(|(tip, _)| i32::try_from(tip.height).ok())
                .unwrap_or(-1);
            if i64::from(height) > i64::from(tip) {
                return ActiveAtHeight::AfterTip {
                    tip,
                };
            }
            match q.chain.ancestor_private(height).and_then(|id| txout_block(&q.chain.reader(), id))
            {
                Some(block) => ActiveAtHeight::Block(block),
                None => ActiveAtHeight::AfterTip {
                    tip,
                },
            }
        });
        read.recv().unwrap_or(ActiveAtHeight::AfterTip {
            tip: -1,
        })
    }

    fn lookup_block(&self, hash: &BlockHash) -> Option<TxOutBlock> {
        let hash = *hash;
        self.txout_at(move |q| q.chain.reader().lookup(&hash))
    }

    /// V's flush and snapshot in one class M turn (RP1a D2), then the scan on its own thread,
    /// interrupted once the server stops running; the best block's height is read live.
    // Core: rpc/blockchain.cpp:1212-1220, :1260; rpc/server.cpp:325-330 RpcInterruptionPoint
    fn txout_set_info(&self, hash_type: CoinStatsHashType) -> Result<TxOutSetInfo, TxOutSetError> {
        let (stats, _copy_point) = scan_coins(self, hash_type, None)?;
        let reader = self.chain.reader();
        let entry = reader.lookup(&stats.best_block).and_then(|id| reader.entry(id));
        let height = entry.ok_or(TxOutSetError::Unreadable)?.height;
        Ok(TxOutSetInfo {
            best_block: stats.best_block,
            height,
            stats: stats.stats,
            disk_size: stats.disk_size,
            #[cfg(feature = "test-hooks")]
            livecopy_counters: _copy_point
                .as_ref()
                .filter(|_| crate::livecopy::enabled())
                .map(crate::livecopy::reply_field),
        })
    }

    /// `txout_set_info`'s turn and scan, whose thread then writes the file. Core's
    /// `LOG_TIME_SECONDS` scope starts on that thread, once the statistics are done, and ends
    /// when the scan does, interrupted or not; the base's height is read from the index there
    /// (the thread never waits on V, LO-9), its `nChainTx` from V afterwards.
    // Core: rpc/blockchain.cpp:3147-3210 CreateUTXOSnapshot; logging/timer.h:30-48
    fn dump_txout_set(
        &self,
        file: File,
        path: &Path,
        temppath: &Path,
    ) -> Result<TxOutSetDump, TxOutSetError> {
        let timer = Arc::new(Mutex::new(None));
        let started = Arc::clone(&timer);
        let reader = self.chain.reader().clone();
        let (path, temppath) = (path.display().to_string(), temppath.display().to_string());
        // Core logs both lines on the RPC worker, so the scan's thread takes the worker's name.
        let worker = crate::logging::thread_name();
        let on_start = move |best: &BlockHash| {
            crate::logging::set_thread_name(&worker);
            // The flushed tip always has an entry (Core's `CHECK_NONFATAL`); without one there
            // is no line, and the missing entry after the scan answers "Unable to read UTXO set".
            let Some(e) = reader.lookup(best).and_then(|id| reader.entry(id)) else {
                return;
            };
            let title = format!(
                "CreateUTXOSnapshot: writing UTXO snapshot at height {} ({best}) to file {path} \
                 (via {temppath})",
                e.height
            );
            tracing::info!("{title} started");
            *started.lock().unwrap_or_else(|p| p.into_inner()) = Some((title, Instant::now()));
        };
        let dump = CoinsDump {
            file: Box::new(file),
            on_start: Box::new(on_start),
        };
        let result =
            scan_coins(self, CoinStatsHashType::HashSerialized, Some(dump)).map(|(s, _)| s);
        let stats = finish_dump_timer(&timer, result, |line| tracing::info!("{line}"))?;
        let reader = self.chain.reader();
        let id = reader.lookup(&stats.best_block).ok_or(TxOutSetError::Unreadable)?;
        let height = reader.entry(id).ok_or(TxOutSetError::Unreadable)?.height;
        let n_chain_tx = self.chain.query(move |q| q.idx.n_chain_tx(id)).recv();
        Ok(TxOutSetDump {
            base: stats.best_block,
            height,
            coins: stats.stats.txouts,
            hash: stats.stats.hash.ok_or(TxOutSetError::Unreadable)?,
            n_chain_tx: n_chain_tx.map_err(|_| TxOutSetError::Unreadable)?.into(),
        })
    }

    /// The block's position in one V query turn: `block`'s entry, or the active chain's block
    /// at the height of the first unspent output `AccessByTxid` reads over V's coins cache, up
    /// to `MAX_OUTPUTS_PER_BLOCK` outputs a txid as Core's does. Then the read from the slot's
    /// block files at that position, as [`Self::read_block`]'s but with no `IsBlockPruned` check
    /// (Core reads the pruned block's null position and logs the failure), the count, and the
    /// proof's partial tree from dashd-p2p.
    // Core: rpc/txoutproof.cpp:76-122; coins.cpp:340-353 AccessByTxid; merkleblock.cpp:30-72
    fn txout_proof(
        &self,
        txids: &[TxHash],
        block: Option<BlockHash>,
    ) -> Result<Vec<u8>, TxOutProofError> {
        use dash_types::codec::BaseCodec as _;

        /// `MaxBlockSize() / GetSerializeSize(CTxOut())`: a null `CTxOut` is 9 bytes.
        // Core: coins.cpp:342
        const MAX_OUTPUTS_PER_BLOCK: u32 = 2_000_000 / 9;

        let coins = self.coins.clone();
        let wanted = txids.to_vec();
        let found = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let id = match block {
                Some(hash) => reader.lookup(&hash).ok_or(TxOutProofError::BlockNotFound)?,
                None => {
                    let coins = coins.ok_or(TxOutProofError::NotYetInBlock)?;
                    // A failed read stops the walk: Core's `CCoinsViewErrorCatcher` aborts the
                    // node, and V's latch has tripped (D57).
                    let mut height = None;
                    'txids: for txid in &wanted {
                        for vout in 0..MAX_OUTPUTS_PER_BLOCK {
                            let out = OutPoint::new(*txid, vout);
                            let (coin, _) = coins(&out).map_err(|_| TxOutProofError::Aborted)?;
                            if let Some(coin) = coin {
                                height = Some(coin.height());
                                break 'txids;
                            }
                        }
                    }
                    height
                        .and_then(|h| q.chain.ancestor_private(h))
                        .ok_or(TxOutProofError::NotYetInBlock)?
                }
            };
            let e = reader.entry(id).ok_or(TxOutProofError::BlockNotFound)?;
            Ok((e.hash, block_pos(&e)))
        });
        let (hash, pos) = found.recv().unwrap_or(Err(TxOutProofError::Aborted))?;
        let files = self.files.as_ref().ok_or(TxOutProofError::Unreadable)?;
        let read = files.read_block(pos, &hash);
        let block = read.map_err(|e| {
            tracing::error!("{e}");
            TxOutProofError::Unreadable
        })?;
        let mut hashes = Vec::with_capacity(block.txs().len());
        let mut matches = Vec::with_capacity(block.txs().len());
        for tx in block.txs() {
            let txid = tx.txid();
            matches.push(txids.binary_search_by_key(txid.as_bytes(), |t| *t.as_bytes()).is_ok());
            hashes.push(*txid.as_bytes());
        }
        if matches.iter().filter(|&&m| m).count() != txids.len() {
            return Err(TxOutProofError::NotAllFound);
        }
        let msg =
            dash_p2p_core::MerkleBlock::new(*block.header().raw(), partial_tree(&hashes, &matches));
        let mut wire = Vec::new();
        msg.encode(&mut wire);
        Ok(wire)
    }

    /// `scantxoutset`'s copy-point flush and walk on its own thread, as `gettxoutsetinfo`'s
    /// scan; the interruption point fires once the server stops running. The tip's height is
    /// read from the index, whose entry for a flushed tip never goes away.
    // Core: rpc/blockchain.cpp:2756-2774
    fn scan_txout_set(
        &self,
        needles: HashSet<Vec<u8>>,
        control: ScanControl,
    ) -> Result<TxOutSetScan, TxOutSetError> {
        let server = self.server.clone();
        let interrupted = Arc::new(move || !server.upgrade().is_some_and(|s| s.is_running()));
        let scan = CoinsScan {
            needles,
            progress: control.progress,
            should_abort: control.should_abort,
            interrupted,
        };
        let job = self.chain.coins_scan(scan).recv().ok().flatten();
        let walk = match job.ok_or(TxOutSetError::Unreadable)?.wait() {
            Ok(walk) => walk,
            Err(CoinsScanError::Interrupted) => return Err(TxOutSetError::Interrupted),
            Err(_) => return Err(TxOutSetError::Unreadable),
        };
        let reader = self.chain.reader();
        let entry = reader.lookup(&walk.best_block).and_then(|id| reader.entry(id));
        let height = entry.ok_or(TxOutSetError::Unreadable)?.height;
        Ok(TxOutSetScan {
            success: walk.success,
            count: walk.count,
            best_block: walk.best_block,
            height,
            unspents: walk.into_outpoints().collect(),
        })
    }
}

/// The end of `CreateUTXOSnapshot`'s `LOG_TIME_SECONDS` scope: once the file's walk started
/// (`timer` holds the title and start), "completed" is logged whatever `result` is, as Core's
/// timer logs from its destructor while an interruption unwinds; a walk that never started (the
/// statistics failed) logs nothing.
// Core: rpc/blockchain.cpp:3184; logging/timer.h
fn finish_dump_timer<T, E>(
    timer: &Mutex<Option<(String, Instant)>>,
    result: Result<T, E>,
    log: impl FnOnce(String),
) -> Result<T, E> {
    if let Some((title, start)) = timer.lock().unwrap_or_else(|p| p.into_inner()).take() {
        log(format!("{title} completed ({:.2}s)", start.elapsed().as_secs_f64()));
    }
    result
}

/// The copy point's counter snapshot (CH5-5 §2.2) in test-hooks builds; nothing in others.
#[cfg(feature = "test-hooks")]
type CopyPointRecord = Option<dashd_store::livecopy::CopyPointSnapshot>;
#[cfg(not(feature = "test-hooks"))]
type CopyPointRecord = ();

/// The coins scan both `gettxoutsetinfo` and `dumptxoutset` run, interrupted once the server
/// stops running; a `dump` is written from its snapshot.
fn scan_coins(
    writer: &Writer,
    hash_type: CoinStatsHashType,
    dump: Option<CoinsDump>,
) -> Result<(CoinsStats, CopyPointRecord), TxOutSetError> {
    let server = writer.server.clone();
    let interrupted = Arc::new(move || !server.upgrade().is_some_and(|s| s.is_running()));
    let job = writer.chain.coins_stats(hash_type, interrupted, dump).recv().ok().flatten();
    let job = job.ok_or(TxOutSetError::Unreadable)?;
    #[cfg(feature = "test-hooks")]
    let record = job.live_copy();
    #[cfg(not(feature = "test-hooks"))]
    let record = ();
    match job.wait() {
        Ok(stats) => Ok((stats, record)),
        Err(CoinsStatsError::Interrupted) => Err(TxOutSetError::Interrupted),
        Err(CoinsStatsError::Write(_)) => Err(TxOutSetError::Unwritable),
        Err(_) => Err(TxOutSetError::Unreadable),
    }
}

/// `getchaintxstats`' facts of `id`.
fn chain_tx_point(q: &ChainQuery<'_>, id: BlockId) -> Option<ChainTxPoint> {
    let e = q.chain.reader().entry(id)?;
    Some(ChainTxPoint {
        hash: e.hash,
        height: e.height,
        time: e.header.time(),
        median_time_past: e.mtp,
        chain_tx: q.idx.n_chain_tx(id),
    })
}

/// RP1a-2b's reads, each one class R turn on V's live index and private active chain (Core's
/// `cs_main` scope) unless it says otherwise. A V that has stopped (`AbortNode`) answers
/// [`Aborted`], as every RP1a read does (D9).
impl ChainState for Writer {
    /// The latch is read for V's own tip in the same turn, as Core reads it under `cs_main`.
    // Core: rpc/blockchain.cpp:1594-1609; validation.cpp:5907-5922 GuessVerificationProgress
    fn tip_info(&self) -> Result<TipInfo, Aborted> {
        let handle = self.chain.view_handle();
        let pruned = self.prune.enabled();
        let automatic_target = match self.prune {
            Prune::Target(target) => Some(target),
            Prune::Off | Prune::Manual => None,
        };
        // Core's `time(nullptr)`: the system time, never the mock time.
        let now = SystemClock.node_now().secs();
        let info = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let (tip, _) = q.chain.private_tip()?;
            let e = reader.entry(tip.id)?;
            let headers = reader.entry(q.chain.best_header())?.height;
            let data = &q.chain.params().chain_tx_data;
            Some(TipInfo {
                height: e.height,
                hash: e.hash,
                bits: e.header.bits(),
                time: e.header.time(),
                median_time_past: e.mtp,
                headers,
                verification_progress: guess_verification_progress(
                    data,
                    q.idx.n_chain_tx(tip.id),
                    e.header.time(),
                    now,
                ),
                // V's own tip, read in this turn (RP1a D35). The published view's latch
                // answers the same here, as V publishes its tip at every command's end (D65),
                // but not outside the turn.
                initial_block_download: handle.ibd_at(Some((e.chain_work, e.header.time()))),
                chain_work: format!("{:064x}", e.chain_work),
                // Core: v24.0.2 src/rpc/blockchain.cpp:1612-1622
                prune: if pruned {
                    Some(PruneInfo {
                        height: q.first_stored_block(tip.id)?.height,
                        automatic_target,
                    })
                } else {
                    None
                },
            })
        });
        // V has its genesis tip from start; none is a V that stopped before it.
        info.recv().ok().flatten().ok_or(Aborted)
    }

    /// Read under the block files' own lock.
    fn size_on_disk(&self) -> u64 {
        self.files.as_ref().map_or(0, |f| f.current_usage())
    }

    /// CS4's report over V's deployments and the node's EHF signals (DEC-1028), once
    /// `GetSignalsStage(block)` has answered with the stored or cached signals, or Core's
    /// exception (BL-270, RP1a D52). A block other than genesis must be valid to
    /// `BLOCK_VALID_SCRIPTS` first (dashpay/dash#8098).
    fn deployment_info(
        &self,
        hash: Option<&BlockHash>,
    ) -> Result<Option<DeploymentReport>, DeploymentError> {
        let hash = hash.copied();
        let report = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let id = match hash {
                Some(hash) => reader.lookup(&hash),
                None => q.chain.private_tip().map(|(tip, _)| tip.id),
            };
            let Some(e) = id.and_then(|id| reader.entry(id)) else {
                return Ok(None);
            };
            // Core: rpc/blockchain.cpp:1723-1726
            if e.prev.is_some() && !e.status.is_valid(Status::VALID_SCRIPTS) {
                return Err(DeploymentError::EhfSignals(UNVALIDATED_BLOCK));
            }
            // Core: rpc/blockchain.cpp:1729
            q.ehf_signals_stage(e.id).map_err(|e| get_for_block_error(&e))?;
            let deployments = q.deployments.deployment_info(e.id).map_err(|e| walk_error(&e))?;
            Ok(Some(DeploymentReport {
                hash: e.hash,
                height: e.height,
                deployments,
            }))
        });
        report.recv().unwrap_or(Err(DeploymentError::Aborted))
    }

    // Core: rpc/blockchain.cpp:2103-2117
    fn chain_tx_final(&self, hash: Option<&BlockHash>) -> Result<ChainTxPoint, ChainTxError> {
        let hash = hash.copied();
        let point = self.chain.query(move |q| {
            let id = match hash {
                Some(hash) => {
                    let id = q.chain.reader().lookup(&hash).ok_or(ChainTxError::NotFound)?;
                    if !q.chain.active_contains_private(id) {
                        return Err(ChainTxError::NotInMainChain);
                    }
                    id
                }
                None => q.chain.private_tip().ok_or(ChainTxError::NotFound)?.0.id,
            };
            chain_tx_point(q, id).ok_or(ChainTxError::NotFound)
        });
        point.recv().unwrap_or(Err(ChainTxError::Aborted))
    }

    fn chain_tx_ancestor(
        &self,
        of: &BlockHash,
        height: u32,
    ) -> Result<Option<ChainTxPoint>, Aborted> {
        let of = *of;
        let point = self.chain.query(move |q| {
            let reader = q.chain.reader();
            chain_tx_point(q, reader.ancestor(reader.lookup(&of)?, height)?)
        });
        point.recv().map_err(|_| Aborted)
    }

    // Core: rpc/blockchain.cpp:1380-1394
    fn txout(&self, out: &OutPoint) -> Result<Option<UnspentCoin>, Aborted> {
        let coins = self.coins.clone().ok_or(Aborted)?;
        let out = *out;
        let read = self.chain.query(move |_| {
            let (coin, best) = coins(&out)?;
            Ok(coin.map(|coin| UnspentCoin {
                coin,
                best_block: best.hash,
                best_height: best.height,
            }))
        });
        read.recv().unwrap_or(Err(Aborted))
    }

    /// Every read in one V query turn, as Core reads under one `cs_main` lock.
    // Core: node/coin.cpp:12-24
    fn txouts(&self, outs: &[OutPoint]) -> Result<Vec<Option<Coin>>, Aborted> {
        let coins = self.coins.clone().ok_or(Aborted)?;
        let outs = outs.to_vec();
        let read = self
            .chain
            .query(move |_| outs.iter().map(|out| coins(out).map(|(coin, _)| coin)).collect());
        read.recv().unwrap_or(Err(Aborted))
    }

    /// The published signatures, as Core reads its handler outside `cs_main`; then the live
    /// index for the block.
    fn best_chainlock(&self) -> Option<BestChainLock> {
        published_chainlock(&self.chain)
    }

    fn has_block(&self, hash: &BlockHash) -> bool {
        self.chain.reader().lookup(hash).is_some()
    }

    // Core: rpc/blockchain.cpp:750-781
    fn headers_from(&self, hash: &BlockHash, count: usize) -> Result<Vec<HeaderFacts>, Aborted> {
        if let Some(headers) = self.published_from(hash, count) {
            return Ok(headers);
        }
        let hash = *hash;
        let headers = self.chain.query(move |q| {
            let reader = q.chain.reader();
            let mut headers = Vec::new();
            let mut at = reader.lookup(&hash);
            while let Some(facts) = at.and_then(|id| header_facts(q, &reader.entry(id)?)) {
                at = facts.next.and_then(|next| reader.lookup(&next));
                headers.push(facts);
                if headers.len() >= count {
                    break;
                }
            }
            headers
        });
        headers.recv().map_err(|_| Aborted)
    }

    // Core: rpc/mining.cpp:66-110 GetNetworkHashPS's reads of the active chain
    fn active_window(&self, height: Option<u32>, back: Back) -> Result<ActiveWindow, Aborted> {
        let (pool, miner) = (self.mempool.clone(), self.miner.clone());
        let turn = self.chain.query(move |q| {
            let (tip, _) = q.chain.private_tip()?;
            let pooled = pool.map_or(0, |pool| {
                let _order = LockOrderGuard::enter(LockRank::Mempool);
                pool.pool().read().size()
            });
            Some((tip.id, pooled, miner.and_then(|miner| miner.last_block_stats())))
        });
        let (tip, pooled, last) = turn.recv().ok().flatten().ok_or(Aborted)?;
        // Off V: the blocks behind a tip never change, and the caller sets how many there are.
        let (height, window) =
            active_window(self.chain.reader(), tip, height, back).ok_or(Aborted)?;
        Ok(ActiveWindow {
            height,
            window,
            pooled,
            last_template: last.map(|last| LastBlockStats {
                size: last.size,
                num_txs: last.num_txs,
            }),
        })
    }
}

/// The height of `tip`, and the window behind the active block at `height` of its chain.
fn active_window(
    reader: &ChainReader,
    tip: BlockId,
    height: Option<u32>,
    back: Back,
) -> Option<(u32, Option<Window>)> {
    let tip_height = reader.entry(tip)?.height;
    let at = height.unwrap_or(tip_height);
    if at > tip_height {
        return Some((tip_height, None));
    }
    let first = reader.entry(reader.ancestor(tip, at)?)?;
    let (mut min_time, mut max_time) = (first.header.time(), first.header.time());
    let mut last_work = first.chain_work;
    let mut prev = first.prev;
    // `pprev` from the block, as Core walks it.
    for _ in 0..back.from_height(at) {
        let e = reader.entry(prev?)?;
        min_time = min_time.min(e.header.time());
        max_time = max_time.max(e.header.time());
        last_work = e.chain_work;
        prev = e.prev;
    }
    let window = Window {
        height: at,
        bits: first.header.bits(),
        work: first.chain_work - last_work,
        min_time,
        max_time,
    };
    Some((tip_height, Some(window)))
}

/// A block command's reply: V answers the lookup and the command's `ActivateBestChain`
/// failure, and drops the reply when an `AbortNode` stops it (`BlockRpcReply`).
fn block_command(
    reply: Result<Result<(), BlockRpcError>, WaitError>,
) -> Result<(), BlockCommandError> {
    match reply {
        Ok(Ok(())) => Ok(()),
        Ok(Err(BlockRpcError::NotFound)) => Err(BlockCommandError::NotFound),
        Ok(Err(BlockRpcError::AbcFailed(state))) => Err(BlockCommandError::AbcFailed(state)),
        Ok(Err(BlockRpcError::AbcThrown(what))) => Err(BlockCommandError::AbcThrown(what)),
        Err(_) => Err(BlockCommandError::Aborted),
    }
}

/// A listener registered on the node's signals until dropped: Core's
/// `RegisterSharedValidationInterface` and `UnregisterSharedValidationInterface` around a call,
/// the second on every path out of it.
struct Registered<'a> {
    signals: &'a ValidationSignals,
    listener: Arc<dyn ValidationInterface>,
}

impl<'a> Registered<'a> {
    fn new(signals: &'a ValidationSignals, listener: impl ValidationInterface + 'static) -> Self {
        let listener: Arc<dyn ValidationInterface> = Arc::new(listener);
        signals.register(Arc::clone(&listener));
        Registered {
            signals,
            listener,
        }
    }
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.signals.unregister(&self.listener);
    }
}

/// `submitblock_StateCatcher` as a listener on V's signals.
struct Catcher(Arc<StateCatcher>);

impl ValidationInterface for Catcher {
    fn block_checked(&self, block: &Block, state: &BlockState, _ibd: bool) {
        self.0.block_checked(block, || validation_state(state));
    }
}

/// V's `BlockValidationState` as the RPC layer's: `submitblock`'s catcher and
/// `getblocktemplate`'s proposal answer read it.
fn validation_state(state: &BlockState) -> ValidationState {
    match state {
        BlockState::Valid => ValidationState::Valid,
        BlockState::Invalid(e) => ValidationState::Invalid(e.clone()),
        BlockState::Error(msg) => ValidationState::Error(msg.clone()),
    }
}

/// V's last published view, read as Core reads `ActiveChain()` under `cs_main`. Its active chain
/// is the view's own (never the live chain); an entry's hash is immutable, so the live index
/// answers it for any block of the view.
struct Published {
    view: Arc<ChainView>,
    reader: ChainReader,
}

impl PublishedChain for Published {
    fn height(&self) -> i32 {
        let snap = &self.view.snap;
        if snap.has_tip() {
            i32::try_from(snap.active.height()).expect("a height fits")
        } else {
            -1
        }
    }

    fn block_hash(&self, height: i32) -> BlockHash {
        // A node's active chain starts at 0 and its index never evicts (`ChainConfig::node`):
        // every height in `0..=height()` has an entry. Anchored or windowed chains are SPV's.
        let at = u32::try_from(height).ok().and_then(|h| self.view.snap.active.at(h));
        let id = at.expect("a height of the active chain");
        self.reader.entry(id).expect("an active block is indexed").hash
    }

    fn bls(&self) -> dash_consensus::BlsCtx {
        self.view.bls
    }
}

/// The network the network commands use: Core's `NodeContext::connman` and `peerman`, from
/// step 12 (the connection manager's threads started, which `addnode onetry` opens through)
/// until shutdown stops the RPC server. Core builds the connection manager at step 6, but no
/// command runs before step 13 ends the warmup, so one attachment serves them all.
#[derive(Default)]
pub struct NetSlot {
    attached: Mutex<Option<NetParts>>,
    /// `node.mn_sync` as `setnetworkactive` passes it, bound by [`command_table`].
    sync: OnceLock<Arc<SyncSlot>>,
}

#[derive(Clone)]
struct NetParts {
    core: Arc<NetCore>,
    shared: Arc<Shared>,
    connman: Arc<ConnMan>,
    rt: tokio::runtime::Handle,
    relay_fees: Option<(i64, i64)>,
    socket_events: &'static str,
}

impl NetSlot {
    fn slot(&self) -> MutexGuard<'_, Option<NetParts>> {
        self.attached.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Step 12: the network core, the peer manager's shared half, the started connection
    /// manager, the network runtime handle, the node's pool, and `-socketevents`' mode.
    pub fn attach(
        &self,
        core: &Arc<NetCore>,
        shared: &Arc<Shared>,
        connman: &Arc<ConnMan>,
        rt: tokio::runtime::Handle,
        mempool: Option<&Arc<NodeMempool>>,
        socket_events: &'static str,
    ) {
        // Core: v24.0.2 src/txmempool.cpp:399-400
        let relay_fees = mempool.map(|mempool| {
            let _order = LockOrderGuard::enter(LockRank::Mempool);
            let options = *mempool.pool().read().options();
            (options.min_relay_feerate, options.incremental_relay_feerate)
        });
        let parts = NetParts {
            core: Arc::clone(core),
            shared: Arc::clone(shared),
            connman: Arc::clone(connman),
            rt,
            relay_fees,
            socket_events,
        };
        assert!(self.slot().replace(parts).is_none(), "the network attaches once");
    }

    pub(crate) fn core(&self) -> Option<Arc<NetCore>> {
        self.slot().as_ref().map(|parts| Arc::clone(&parts.core))
    }

    /// The peer manager's shared half: Core's `node.peerman`.
    fn shared(&self) -> Option<Arc<Shared>> {
        self.slot().as_ref().map(|parts| Arc::clone(&parts.shared))
    }

    /// Shutdown: the commands no longer reach the network, which stops next.
    pub fn detach(&self) {
        self.slot().take();
    }

    /// `EnsurePeerman`, then `PeerManager::FetchBlock(peer_id, *index)` for the block `hash`.
    /// `Some(Ok(()))` or `Some(Err(msg))` with `FetchBlock`'s exact string. The wait lasts until
    /// the actor's next drain point (plan §2.4), and the slot's lock is not held across it.
    ///
    /// `None` when the slot was never attached or is detached (rb:507's null `peerman`), or for
    /// a request made once the processor is stopped (`FetchBlockError::Stopped`), which answers
    /// at once. Core's HTTP workers keep running the requests accepted before `Interrupt`
    /// (httpserver.cpp:114-117, 540-550), and their `FetchBlock` reaches a live peer manager
    /// until `StopHTTPServer` has joined them and `StopHandlers` runs (init.cpp:286, 329-337).
    /// So after the interrupt the actor keeps answering requests until the processor stops,
    /// which the node does after `rpc.stop()` and this slot's detach (P2a-net D51). Call it
    /// from an RPC worker, never from V's thread (BL-503).
    // Core (v24.0.0): rpc/blockchain.cpp:507, :528-530; net_processing.cpp:2062-2094
    pub fn fetch_block(&self, hash: &BlockHash, peer_id: i64) -> Option<Result<(), String>> {
        let shared = self.slot().as_ref().map(|parts| Arc::clone(&parts.shared))?;
        match shared.fetch_block(*hash, peer_id) {
            Ok(()) => Some(Ok(())),
            Err(e) => Some(Err(e.core_message()?.to_owned())),
        }
    }
}

impl SporkRelay for NetSlot {
    /// The spork handler's inventory, queued on every peer's inventory relay.
    // Core: v24.0.2 src/rpc/node.cpp:240-241
    fn relay_spork(&self, hash: &dash_evo::spork::SporkHash) -> Option<()> {
        let shared = self.slot().as_ref().map(|parts| Arc::clone(&parts.shared))?;
        let inv = dash_p2p_core::Inventory::new(
            dash_p2p_core::InvType::Spork,
            <dash_num::Hash256 as dash_types::Numeric>::from_lendian(*hash),
        );
        shared.relay_inv(&inv);
        Some(())
    }
}

impl NodeNet for NetSlot {
    /// `GetNodeStats` (every peer not marked for disconnection, in table order), then each
    /// peer's `GetNodeStateStats`, skipping a peer whose state is gone as Core does. The slot's
    /// lock is not held across the reads: the state stats may wait for V's next publication.
    // Core: rpc/net.cpp:215-231, net.cpp:4563-4576 CConnman::GetNodeStats
    fn peer_info(&self) -> Option<Vec<PeerInfo>> {
        let NetParts {
            core,
            shared,
            ..
        } = self.slot().clone()?;
        let peers = core
            .peers()
            .iter()
            .filter(|peer| !peer.disconnect_requested())
            .filter_map(|peer| {
                let stats = NodeStats::of(&core, peer);
                let state = shared.node_state_stats(peer)?;
                Some(peer_info_from(stats, state))
            })
            .collect();
        Some(peers)
    }

    /// The core's and the peer manager's state. The socket events are the mode
    /// `-socketevents` names. The relay fees are the node's pool's, none without one. Each network's proxy is the configured one (P8a).
    // Core: rpc/net.cpp:690-737, net.cpp:4520-4540 CConnman::GetNodeCount
    // Core: v24.0.2 src/rpc/net.cpp:720-723
    fn network_info(&self) -> Option<NetworkInfo> {
        let NetParts {
            core,
            shared,
            relay_fees,
            socket_events,
            ..
        } = self.slot().clone()?;
        let mut connections = ConnectionCounts::default();
        let mut connections_mn = ConnectionCounts::default();
        for peer in core.peers().iter().filter(|peer| !peer.disconnect_requested()) {
            connections.add(peer.is_inbound());
            if peer.verified_proreg_hash() != [0; 32] {
                connections_mn.add(peer.is_inbound());
            }
        }
        let identity = shared.identity();
        Some(NetworkInfo {
            version: CORE_CLIENT_VERSION,
            build_version: FULL_VERSION.to_owned(),
            subversion: String::from_utf8_lossy(identity.user_agent.as_bytes()).into_owned(),
            protocol_version: identity.protocol_version.get(),
            local_services: core.config().local_services.get(),
            local_relay: !shared.ignores_incoming_txs(),
            time_offset: Some(core.time_offset()),
            network_active: core.network_active(),
            connections,
            connections_mn,
            socket_events,
            networks: [Network::Ipv4, Network::Ipv6, Network::Onion, Network::I2p, Network::Cjdns]
                .into_iter()
                .map(|net| NetworkReach {
                    name: net.name(),
                    reachable: core.is_reachable(net),
                    proxy: core.proxy(net).map(|p| (p.to_string(), p.randomize_credentials)),
                })
                .collect(),
            relay_fees,
            local_addresses: core
                .local_addresses()
                .into_iter()
                .map(|(addr, port, score)| LocalAddress {
                    address: addr.to_string(),
                    port,
                    score,
                })
                .collect(),
        })
    }

    /// A change of the value makes `mn_sync`'s unforced, notifying `Reset()`.
    // Core: v24.0.7 src/rpc/net.cpp:933; src/net.cpp:3932-3937
    fn set_network_active(&self, active: bool) -> Option<bool> {
        let core = self.core()?;
        if core.set_network_active(active)
            && let Some(sync) = self.sync.get().and_then(|s| s.mn_sync())
        {
            sync.reset(false);
        }
        Some(core.network_active())
    }

    fn v2_transport(&self) -> Option<bool> {
        Some(self.core()?.we_advertise_v2())
    }

    /// The slot's lock is not held across the connect, which may take `-timeout`. The result is
    /// dropped, as Core's RPC drops it.
    // Core: rpc/net.cpp:355-360, net.cpp:3586-3665 CConnman::OpenNetworkConnection
    fn open_one_try(&self, node: &str, use_v2: bool) {
        let connman = self.slot().as_ref().map(|parts| Arc::clone(&parts.connman));
        if let Some(connman) = connman {
            let _ = connman.open_one_try_blocking(node, use_v2);
        }
    }

    fn add_node(&self, node: &str, use_v2: bool) -> bool {
        self.core().is_some_and(|core| {
            core.add_node(AddedNode {
                node: node.to_owned(),
                use_v2,
            })
        })
    }

    fn remove_added_node(&self, node: &str) -> bool {
        self.core().is_some_and(|core| core.remove_added_node(node))
    }

    fn disconnect_by_address(&self, address: &str) -> bool {
        self.core().is_some_and(|core| core.disconnect_by_name(address))
    }

    fn disconnect_by_id(&self, id: i64) -> bool {
        self.core().is_some_and(|core| core.disconnect_by_id(id))
    }

    fn try_mark_verified(
        &self,
        id: i64,
        proreg_hash: [u8; 32],
        pubkey_hash: [u8; 32],
    ) -> Option<bool> {
        self.core().map(|core| core.try_mark_verified(id, proreg_hash, pubkey_hash))
    }

    fn set_masternode_thread_active(&self, active: bool) -> Option<bool> {
        let core = self.core()?;
        core.set_masternode_thread_active(active);
        Some(core.masternode_thread_active())
    }

    fn added_node_info(&self) -> Option<Vec<AddedNodeInfo>> {
        let to_rpc = |info: dash_p2p::dial::AddedNodeInfo| AddedNodeInfo {
            added_node: info.node.node,
            connected: info.connection.map(|c| (c.service.to_string(), c.inbound)),
        };
        self.core().map(|core| core.added_node_info(true).into_iter().map(to_rpc).collect())
    }

    fn fetch_block(&self, hash: &BlockHash, peer_id: i64) -> Option<Result<(), String>> {
        NetSlot::fetch_block(self, hash, peer_id)
    }

    // Core: v24.0.2 src/rpc/net.cpp:90-95
    fn send_pings(&self) -> Option<()> {
        let shared = self.slot().as_ref().map(|parts| Arc::clone(&parts.shared))?;
        shared.send_pings();
        Some(())
    }

    /// The slot's lock is not held across the connect, which may take `-timeout`.
    // Core: v24.0.2 src/rpc/net.cpp:428-431, src/net.cpp:2040-2075 CConnman::AddConnection
    fn add_connection(
        &self,
        address: &str,
        conn_type: AddConnectionType,
        use_v2: bool,
    ) -> Option<bool> {
        let connman = self.slot().as_ref().map(|parts| Arc::clone(&parts.connman))?;
        let conn_type = match conn_type {
            AddConnectionType::OutboundFullRelay => ConnectionType::OutboundFullRelay,
            AddConnectionType::BlockRelay => ConnectionType::BlockRelay,
            AddConnectionType::AddrFetch => ConnectionType::AddrFetch,
            AddConnectionType::Feeler => ConnectionType::Feeler,
        };
        Some(connman.add_connection_blocking(address, conn_type, use_v2))
    }

    // Core: v24.0.2 src/rpc/net.cpp:1023-1025, src/netbase.cpp:833-840
    fn addrman_cjdns_reachable(&self) -> Option<bool> {
        Some(self.core()?.is_reachable(Network::Cjdns))
    }

    // Core: v24.0.2 src/netbase.cpp:176-192
    fn lookup_host(&self, host: &str) -> Option<NetAddr> {
        dash_p2p::lookup::lookup_host(host)
    }

    // Core: v24.0.2 src/rpc/net.cpp:1036-1042
    fn add_peer_address(
        &self,
        service: &Service,
        services: u64,
        time: i64,
        source: &NetAddr,
    ) -> Option<bool> {
        let core = self.core()?;
        let addr = Address {
            service: service.clone(),
            services: ServiceFlags::new(services),
            time: time as u32,
        };
        Some(core.addrman().add(std::slice::from_ref(&addr), source, 0, core.clock().node_now().0))
    }

    // Core: v24.0.2 src/rpc/net.cpp:1043-1046
    fn good_peer_address(&self, service: &Service) {
        if let Some(core) = self.core() {
            core.addrman().good(service, core.clock().node_now().0);
        }
    }

    // Core: v24.0.2 src/rpc/net.cpp:983-994, src/net.cpp:4277-4286 CConnman::GetAddresses
    fn node_addresses(&self, count: usize, network: Option<Network>) -> Option<Vec<NodeAddress>> {
        let core = self.core()?;
        let allow_private_net = core.config().allow_private_net;
        let addrs = dashd_net::relay::get_addresses_for(&core, count, 0, network);
        Some(
            addrs
                .into_iter()
                .map(|addr| NodeAddress {
                    time: i64::from(addr.time),
                    services: addr.services.get(),
                    address: addr.service.addr.to_string(),
                    port: addr.service.port,
                    network: addr.service.addr.net_class(allow_private_net).name(),
                })
                .collect(),
        )
    }

    // Core: v24.0.2 src/rpc/net.cpp:1082-1096; src/net.h:1379-1381
    fn send_msg_to_peer(&self, peer_id: i64, msg_type: &str, payload: Vec<u8>) -> Option<bool> {
        let core = self.core()?;
        let Some(peer) = core.peer(peer_id).filter(fully_connected) else {
            return Some(false);
        };
        core.push(
            &peer,
            OutMsg::new(CommandString::from_bytes(msg_type_command(msg_type)), payload),
        );
        Some(true)
    }

    // Core: v24.0.2 src/rpc/net.cpp:1154-1173
    fn addrman_info(&self) -> Option<AddrmanInfo> {
        let core = self.core()?;
        let am = core.addrman();
        let counts = |net: Option<Network>| AddrmanCounts {
            new: am.size(net, Some(true)),
            tried: am.size(net, Some(false)),
            total: am.size(net, None),
        };
        Some(AddrmanInfo {
            ipv4: counts(Some(Network::Ipv4)),
            ipv6: counts(Some(Network::Ipv6)),
            onion: counts(Some(Network::Onion)),
            i2p: counts(Some(Network::I2p)),
            cjdns: counts(Some(Network::Cjdns)),
            all_networks: counts(None),
        })
    }

    // Core: v24.0.2 src/rpc/net.cpp:1178-1241
    fn raw_addrman(&self) -> Option<RawAddrman> {
        let core = self.core()?;
        let allow_private_net = core.config().allow_private_net;
        let entries = |from_tried: bool| {
            core.addrman()
                .get_entries(from_tried)
                .into_iter()
                .map(|(info, pos)| RawAddrmanEntry {
                    bucket: pos.bucket,
                    position: pos.position,
                    address: info.service.addr.to_string(),
                    port: info.service.port,
                    services: info.services.get(),
                    time: info.time,
                    network: info.service.addr.net_class(allow_private_net).name(),
                    source: info.source.to_string(),
                    source_network: info.source.net_class(allow_private_net).name(),
                })
                .collect()
        };
        Some(RawAddrman {
            new: entries(false),
            tried: entries(true),
        })
    }

    // Core: v24.0.2 src/netbase.cpp:194-217
    fn lookup_service(&self, address: &str) -> Option<Service> {
        dash_p2p::lookup::lookup(address)
    }

    /// The slot's lock is not held across the connect, which may take `-timeout`.
    /// It calls `NetCore::open` directly, so `ConnMan`'s open filter (set only by test harnesses)
    /// does not apply.
    /// Core's `OpenMasternodeConnection` defaults its third parameter to
    /// `MasternodeProbeConn::IsConnection`, so `masternode connect` opens a probe connection.
    // Core: v24.0.2 src/rpc/masternode.cpp:79-82; src/net.h:1345; src/net.cpp:3687-3690
    fn open_masternode_connection(&self, service: &Service, use_v2: bool) -> Option<bool> {
        let (core, rt) = {
            let slot = self.slot();
            let parts = slot.as_ref()?;
            (Arc::clone(&parts.core), parts.rt.clone())
        };
        let req = OpenRequest {
            target: Target::Addr(Address {
                service: service.clone(),
                services: ServiceFlags::NODE_NETWORK,
                time: 0,
            }),
            conn_type: ConnectionType::OutboundFullRelay,
            count_failure: false,
            grant: None,
            use_v2,
            masternode: true,
            masternode_probe: true,
        };
        let _ = rt.block_on(core.open(req));
        // Core: v24.0.2 src/net.h:1361-1365, :1386-1391; src/net.cpp:4934-4939
        Some(core.peers().iter().any(|p| p.addr().service == *service))
    }

    // Core: v24.0.2 src/rpc/net.cpp:563-610; src/net.cpp:92, :4665-4740
    fn net_totals(&self) -> Option<NetTotals> {
        let core = self.core()?;
        let totals = core.net_totals();
        Some(NetTotals {
            total_bytes_recv: totals.recv,
            total_bytes_sent: totals.sent,
            upload_target: UploadTarget {
                timeframe: core.max_outbound_timeframe(),
                target: core.max_outbound_target(),
                target_reached: core.outbound_target_reached(false),
                serve_historical_blocks: !core.outbound_target_reached(true),
                bytes_left_in_cycle: core.outbound_target_bytes_left(),
                time_left_in_cycle: core.max_outbound_time_left_in_cycle(),
            },
        })
    }

    // Core: v24.0.2 src/rpc/net.cpp:743-826
    fn set_ban(&self, subnet: &str, command: SetBan) -> Option<Result<(), RpcError>> {
        use dashd_net::bans::{self, SetBanError};
        let command = match command {
            SetBan::Add {
                bantime,
                absolute,
            } => bans::SetBan::Add {
                bantime,
                absolute,
            },
            SetBan::Remove => bans::SetBan::Remove,
        };
        let core = self.core()?;
        Some(bans::set_ban(&core, subnet, command).map_err(|e| match e {
            SetBanError::InvalidIpOrSubnet(m) => RpcError::new(RPC_CLIENT_INVALID_IP_OR_SUBNET, m),
            SetBanError::AlreadyBanned(m) => RpcError::new(RPC_CLIENT_NODE_ALREADY_ADDED, m),
            SetBanError::InvalidParameter(m) => RpcError::new(RPC_INVALID_PARAMETER, m),
        }))
    }

    fn banned(&self) -> Option<Vec<BannedRow>> {
        let core = self.core()?;
        Some(
            dashd_net::bans::banned_rows(&core)
                .into_iter()
                .map(|r| BannedRow {
                    address: r.address,
                    ban_created: r.ban_created,
                    banned_until: r.banned_until,
                    ban_duration: r.ban_duration,
                    time_remaining: r.time_remaining,
                })
                .collect(),
        )
    }

    fn clear_banned(&self) -> Option<()> {
        self.core()?.clear_banned();
        Some(())
    }

    fn clear_discouraged(&self) -> Option<()> {
        self.core()?.clear_discouraged();
        Some(())
    }
}

/// `sendmsgtopeer`'s msg_type as the V1 header's command: the bytes before the first NUL,
/// zero-padded. The RPC has already refused more than 12 bytes.
// Core: v24.0.2 src/net.cpp:840; src/protocol.cpp:220-221
fn msg_type_command(msg_type: &str) -> [u8; 12] {
    let mut cmd = [0u8; 12];
    let bytes = msg_type.as_bytes();
    let bytes = &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())];
    let len = bytes.len().min(cmd.len());
    cmd[..len].copy_from_slice(&bytes[..len]);
    cmd
}

/// Core's `DEFAULT_SOCKETEVENTS`, which `compat.h` picks by the target (`__linux__` includes Android).
// Core: compat/compat.h:102-112, util/sock.h:18-26
pub const DEFAULT_SOCKET_EVENTS: &str = if cfg!(target_os = "linux") || cfg!(target_os = "android")
{
    "epoll"
} else if cfg!(target_os = "freebsd") || cfg!(target_vendor = "apple") {
    "kqueue"
} else {
    "select"
};

/// The plain-data view of one peer's stats, rendered with Core's helpers. The MNAUTH hashes
/// are the ones a verified MNAUTH (or, on regtest, the `mnauth` RPC) set on the connection;
/// they stay zero otherwise, and then `verified_*` are left out. `last_tx_time` is when a
/// transaction from the peer last entered the mempool, 0 if none has.
// Core: rpc/net.cpp:239-244; rpc/node.cpp:291-322; net_processing.cpp:4974 at v24.0.2
fn peer_info_from(stats: NodeStats, state: NodeStateStats) -> PeerInfo {
    PeerInfo {
        id: stats.id,
        addr_name: stats.addr_name,
        addr_bind: stats.addr_bind.addr.is_valid().then(|| stats.addr_bind.to_string()),
        addr_local: stats.addr_local,
        network: stats.network.name(),
        mapped_as: stats.mapped_as,
        services: state.their_services.get(),
        relay_txs: state.relay_txs,
        verified_proregtx_hash: stats.verified_proreg_hash,
        verified_pubkey_hash: stats.verified_pubkey_hash,
        last_send: stats.last_send,
        last_recv: stats.last_recv,
        last_tx_time: stats.last_tx_time,
        last_block_time: stats.last_block_time,
        send_bytes: stats.send_bytes,
        recv_bytes: stats.recv_bytes,
        connected: stats.connected,
        time_offset: stats.time_offset,
        last_ping_us: stats.last_ping_us,
        min_ping_us: stats.min_ping_us,
        ping_wait_us: state.ping_wait_us,
        version: stats.version,
        clean_subver: stats.clean_subver,
        inbound: stats.inbound,
        bip152_highbandwidth_to: stats.bip152_highbandwidth_to,
        bip152_highbandwidth_from: stats.bip152_highbandwidth_from,
        masternode_connection: stats.masternode_connection,
        misbehavior_score: state.misbehavior_score,
        starting_height: state.starting_height,
        sync_height: state.sync_height,
        common_height: state.common_height,
        heights_in_flight: state.heights_in_flight,
        addr_relay_enabled: state.addr_relay_enabled,
        addr_processed: state.addr_processed,
        addr_rate_limited: state.addr_rate_limited,
        permissions: permission_strings(stats.permissions),
        send_bytes_per_msg: by_name(stats.send_bytes_per_msg),
        recv_bytes_per_msg: by_name(stats.recv_bytes_per_msg),
        conn_type: stats.conn_type.as_str(),
        transport_type: stats.transport.kind.as_str(),
        // `HexStr` of the session ID's bytes, in order.
        session_id: stats
            .transport
            .session_id
            .map(|id| id.iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_default(),
    }
}

/// A message-type map keyed by the types' names.
fn by_name(map: HashMap<CommandString, u64>) -> BTreeMap<String, u64> {
    map.into_iter().map(|(msg, bytes)| (msg.to_string(), bytes)).collect()
}

/// `node.spent_index` and the mempool, as `getspentinfo` and `TxToJSON` read them.
fn spent_seams(chain: &Arc<ChainSlot>) -> SpentSeams {
    SpentSeams {
        chain: Arc::clone(chain) as _,
        pool: Arc::clone(chain) as _,
    }
}

/// What `getblockchaininfo` gives as `chain`: a devnet's name, else the network's.
// Core: rpc/blockchain.cpp:1588-1592 at v24.0.7
pub(crate) fn chain_name(params: &ChainSetup) -> &str {
    params.devnet_name.as_deref().unwrap_or(params.network.network_id())
}

/// Core's command table (`tableRPC`) with the commands registered so far. Core registers them
/// whether or not `-server` starts the servers.
#[expect(
    clippy::too_many_arguments,
    reason = "Core's NodeContext as the commands reach it: the control parts, the mocking pair, one slot per part init builds later, the deprecation flag and the network's data directory"
)]
pub fn command_table(
    params: &ChainSetup,
    logger: &Arc<Logger>,
    shutdown: &Arc<ShutdownState>,
    clock: &Arc<MockClock>,
    mock: (bool, &Scheduler),
    chain: &Arc<ChainSlot>,
    net: &Arc<NetSlot>,
    sync: &Arc<SyncSlot>,
    warnings: &Arc<Warnings>,
    deprecated: DeprecatedRpc,
    data_dir_net: PathBuf,
) -> Arc<RpcServer> {
    let _ = chain.deprecated.set(deprecated);
    let _ = net.sync.set(Arc::clone(sync));
    chain.set_llmq_types(params);
    let islocks: Arc<dyn IsLockView> = Arc::clone(chain) as _;
    let table = control_table(logger, shutdown, clock, mock, chain, net);
    chain.set_mempool_dump(data_dir_net.join("mempool.dat"), logger);
    // Attach copies the server before a test builds its table. The coins scan reads the copy.
    let weak = Arc::downgrade(&table);
    chain.server.push(weak.clone());
    if let Some(writer) = chain.slot().as_mut() {
        writer.server = weak;
    }
    dashd_rpc::blockchain::register_blockchain_commands(
        &table,
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
        Arc::clone(&islocks),
    );
    dashd_rpc::blockchain::register_wait_commands(&table, Arc::clone(&chain.block_change));
    dashd_rpc::blockchain::register_dump_commands(&table, Arc::clone(chain) as _, data_dir_net);
    dashd_rpc::blockchain::register_chain_state_commands(
        &table,
        Arc::clone(chain) as _,
        ChainStateParams {
            chain: chain_name(params).to_owned(),
            pow_target_spacing: params.consensus.pow_target_spacing,
            softforks: deprecated.softforks,
            key_io: key_io_params(params),
            warnings: Arc::clone(warnings) as _,
        },
    );
    dashd_rpc::blockchain::register_spent_commands(&table, spent_seams(chain));
    dashd_rpc::blockchain::register_address_mempool_command(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        key_io_params(params),
    );
    dashd_rpc::mining::register_mining_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        key_io_params(params),
    );
    dashd_rpc::mining::register_block_template_command(
        &table,
        Arc::clone(chain) as _,
        key_io_params(params),
    );
    let stopped = Arc::clone(chain);
    table.on_stopped(move || stopped.wake_tip_waiters());
    dashd_rpc::mining::register_mining_info_commands(
        &table,
        Arc::clone(chain) as _,
        MiningInfoParams {
            network_id: params.network.network_id().to_owned(),
            difficulty_adjustment_interval: params.consensus.pow_target_timespan
                / params.consensus.pow_target_spacing,
            warnings: Arc::clone(warnings) as _,
        },
    );
    dashd_rpc::util::register_util_commands(&table, key_io_params(params));
    dashd_rpc::blockchain::register_specialtx_commands(
        &table,
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
        Arc::clone(&islocks),
        spent_seams(chain),
    );
    dashd_rpc::blockchain::register_txoutproof_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
    );
    dashd_rpc::blockchain::register_verifyislock_command(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
    );
    dashd_rpc::rawtransaction::register_rawtransaction_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
        UnlockSeams {
            mempool: Arc::clone(chain) as _,
            islocks: Arc::clone(&islocks),
        },
    );
    dashd_rpc::rawtransaction::psbt::register_psbt_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
    );
    dashd_rpc::mempool::register_mempool_commands(
        &table,
        Arc::clone(chain) as _,
        islocks,
        Arc::clone(chain) as _,
    );
    dashd_rpc::mempool::register_fee_commands(&table, Arc::clone(chain) as _);
    dashd_rpc::mempool::register_broadcast_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::new(mempool::NodeBroadcast {
            chain: Arc::clone(chain),
            net: Arc::clone(net),
        }),
    );
    let genesis = dash_consensus::params::genesis_block(params);
    dashd_rpc::indexes::register_index_commands(
        &table,
        Arc::clone(chain) as _,
        IndexSeams {
            lookup: Arc::clone(chain) as _,
            islocks: Arc::clone(chain) as _,
            genesis_coinbase: TxHash::from(*genesis.header().merkle_root().as_bytes()),
            spent: spent_seams(chain),
        },
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
    );
    dashd_rpc::blockchain::register_scan_commands(
        &table,
        Arc::clone(chain) as _,
        key_io_params(params),
    );
    dashd_rpc::blockchain::register_scanblocks_command(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        key_io_params(params),
    );
    dashd_rpc::peers::register_net_commands(
        &table,
        Arc::clone(net) as _,
        Arc::clone(warnings) as _,
        deprecated.banscore,
    );
    dashd_rpc::blockchain::register_fetch_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(net) as _,
    );
    dashd_rpc::peers::register_mnauth_commands(
        &table,
        Arc::clone(net) as _,
        Arc::clone(chain) as _,
    );
    dashd_rpc::peers::register_mnthread_commands(&table, Arc::clone(net) as _);
    dashd_rpc::dash::register_dash_commands(
        &table,
        Arc::clone(sync) as _,
        Arc::clone(sync) as _,
        Arc::clone(net) as _,
    );
    dashd_rpc::coinjoin::register_coinjoin_commands(&table, Arc::clone(sync) as _);
    dashd_rpc::governance::register_governance_commands(
        &table,
        Arc::new(governance::GovernanceRpc {
            chain: Arc::clone(chain),
            sync: Arc::clone(sync),
        }),
        Arc::clone(chain) as _,
    );
    dashd_rpc::governance::register_governance_info_commands(
        &table,
        Arc::clone(chain) as _,
        dash_governance::GovParams::from_chain_params(params).ok(),
    );
    dashd_rpc::governance::register_governance_check_commands(
        &table,
        Arc::clone(net) as _,
        dash_governance::GovParams::from_chain_params(params).ok(),
    );
    dashd_rpc::evo::register_bls_commands(&table, deprecated.legacy_mn, deprecated.permissive_bool);
    dashd_rpc::evo::register_proof_commands(&table, Arc::clone(&chain.proof_memos));
    dashd_rpc::evo::register_proof_build_commands(&table, Arc::clone(chain) as _);
    dashd_rpc::evo::register_evo_commands(
        &table,
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
        Some(Arc::clone(chain) as _),
        chain.wallets().clone(),
    );
    dashd_rpc::evo::register_recsig_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
    );
    dashd_rpc::evo::register_sign_commands(&table, Arc::clone(chain) as _, Arc::clone(chain) as _);
    dashd_rpc::masternode::register_masternode_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::clone(net) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
        deprecated.permissive_bool,
    );
    dashd_rpc::masternode::register_masternode_payments_commands(
        &table,
        Arc::clone(chain) as _,
        Arc::new(governance::GovernanceRpc {
            chain: Arc::clone(chain),
            sync: Arc::clone(sync),
        }),
        Arc::clone(chain) as _,
        TxJsonParams {
            key_io: key_io_params(params),
            service: deprecated.service,
        },
    );
    // Core: v24.0.3 src/init.cpp:1618-1619
    #[cfg(feature = "zmq")]
    dashd_rpc::zmq::register_zmq_commands(&table, Arc::clone(&chain.zmq));
    #[cfg(feature = "test-hooks")]
    crate::livecopy::register(&table);
    table
}

/// `enumeratesigners` over the device command of `-signer`.
#[cfg(unix)]
pub fn register_signer(table: &RpcServer, command: String, params: &ChainSetup) {
    let chain = params.network.network_id();
    dashd_rpc::signer::register_signer_commands(table, command, move |command| {
        let signers = dashd_wallet::external_signer::ExternalSigner::enumerate(command, chain)?;
        Ok(signers.into_iter().map(|s| (s.fingerprint, s.name)).collect())
    });
}

/// SPV mode's command table: the commands that read no chainstate, network or mempool. The SPV
/// host registers its own on top; every other method is not found.
pub fn spv_command_table(
    params: &ChainSetup,
    logger: &Arc<Logger>,
    shutdown: &Arc<ShutdownState>,
    clock: &Arc<MockClock>,
    mock: (bool, &Scheduler),
) -> Arc<RpcServer> {
    let table = control_table(logger, shutdown, clock, mock, &Arc::default(), &Arc::default());
    let key_io = key_io_params(params);
    dashd_rpc::util::register_util_commands(&table, key_io.clone());
    dashd_rpc::rawtransaction::register_rawtransaction_decode_commands(
        &table,
        TxJsonParams {
            key_io,
            service: false,
        },
    );
    table
}

/// A command table with the control commands, over the node's [`Control`]. `chain` orders
/// `setmocktime` and `mockscheduler` with V once V runs; `net` carries `mockscheduler` to the
/// peer manager once the network attaches.
fn control_table(
    logger: &Arc<Logger>,
    shutdown: &Arc<ShutdownState>,
    clock: &Arc<MockClock>,
    mock: (bool, &Scheduler),
    chain: &Arc<ChainSlot>,
    net: &Arc<NetSlot>,
) -> Arc<RpcServer> {
    let control = Control {
        logger: Arc::clone(logger),
        shutdown: Arc::clone(shutdown),
        clock: Arc::clone(clock),
        // Core's `GetStartupTime`: the system time at static initialization, before any mock
        // time is set, which init follows closely. `uptime` subtracts it from the mockable clock.
        startup_time: dash_clock::SystemClock.node_now().secs(),
        mockable: mock.0,
        scheduler: mock.1.clone(),
        chain: Arc::clone(chain),
        net: Arc::clone(net),
    };
    let table = Arc::new(RpcServer::new(Arc::new(control)));
    dashd_rpc::commands::register_control_commands(&table);
    table
}

/// What REST reads: the command table and the objects [`command_table`]'s commands read, Core's
/// `NodeContext`. Before the slot attaches, and in SPV mode, the chain is Core's null `chainman`.
fn rest_context(
    table: &Arc<RpcServer>,
    chain: &Arc<ChainSlot>,
    params: &ChainSetup,
) -> RestContext {
    RestContext {
        server: Arc::clone(table),
        chain: Arc::clone(chain) as _,
        lookup: Arc::clone(chain) as _,
        islocks: Arc::clone(chain) as _,
        mempool: Some(Arc::clone(chain) as _),
        tx_json: TxJsonParams {
            key_io: key_io_params(params),
            service: chain.deprecated.get().is_some_and(|d| d.service),
        },
    }
}

/// The `-deprecatedrpc` methods the commands read: Core's `IsDeprecatedRPCEnabled`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeprecatedRpc {
    pub permissive_bool: bool,
    /// `bls generate`'s deprecated legacy scheme argument.
    pub legacy_mn: bool,
    /// `getpeerinfo`'s `banscore`.
    pub banscore: bool,
    /// `getblockchaininfo`'s `softforks`.
    pub softforks: bool,
    /// A ProTx's `service` and Evo platform ports (`IsServiceDeprecatedRPCEnabled`).
    pub service: bool,
}

/// The node's HTTP and RPC servers. A part that has not started is `None`; its interrupt and stop
/// still log what Core's log with nothing to stop.
#[derive(Default)]
pub struct Servers {
    /// From [`Self::start`], Core's `AppInitServers`, on.
    table: Option<Arc<RpcServer>>,
    http: Option<HttpServer>,
    rpc: Option<Arc<HttpRpc>>,
    rest: Option<Rest>,
    interrupted: AtomicBool,
    stopped: bool,
}

impl Servers {
    /// Core's `AppInitServers`: the HTTP server, the command table, the JSON-RPC endpoint, REST
    /// with `-rest`, then the HTTP server's threads. `InitMessage` sets the warmup status from
    /// here on. What started before a failure stays, for the shutdown to stop.
    // Core: init.cpp:983-997, 1634-1638; v24.0.3 src/init.cpp:1000
    pub fn start(
        &mut self,
        ui: &Ui,
        args: &ArgsManager,
        table: &Arc<RpcServer>,
        shutdown: &Arc<ShutdownState>,
        rest: (&Arc<ChainSlot>, &ChainSetup),
    ) -> Result<(), InitFailure> {
        self.table = Some(Arc::clone(table));
        // Weak: the wallet commands in the table own the `Ui`.
        let warmup = Arc::downgrade(table);
        ui.connect_init_message(move |msg| {
            if let Some(table) = warmup.upgrade() {
                table.set_warmup_status(msg);
            }
        });
        let resolve = |name: &str, allow_lookup: bool| {
            host::get_addr_info(name, allow_lookup).first().map(|(ip, _)| *ip)
        };
        let requested = Arc::clone(shutdown);
        let http =
            HttpServer::init(args, &resolve, Arc::new(move || requested.shutdown_requested()))
                .map_err(|e| {
                    if let InitError::AllowIp(text) = e {
                        // `ThreadSafeMessageBox(MSG_ERROR)` without a GUI.
                        ui.init_error(&text);
                    }
                    InitFailure::Error(HTTP_START_FAILED.to_owned())
                })?;
        let http = self.http.insert(http);
        table.start();
        let rpc = HttpRpc::start(Arc::clone(table), http, args)
            .map_err(|_| InitFailure::Error(HTTP_START_FAILED.to_owned()))?;
        self.rpc = Some(rpc);
        let rest_on = crate::init::support::served(args, "-rest")
            && args.get_bool_arg("-rest", DEFAULT_REST_ENABLE)?;
        self.rest = rest_on.then(|| Rest::start(rest_context(table, rest.0, rest.1), http));
        http.start();
        Ok(())
    }

    /// Whether [`Self::start`] has run, as only with `-server`.
    pub fn is_started(&self) -> bool {
        self.table.is_some()
    }

    /// Core's `SetRPCWarmupFinished`.
    pub fn set_warmup_finished(&self) {
        if let Some(table) = &self.table {
            table.set_warmup_finished();
        }
    }

    /// Core's `InterruptHTTPServer`, `InterruptHTTPRPC`, `InterruptRPC`, `InterruptREST`, which
    /// also run without `-server`. Core's `InterruptRPC` runs once. Does nothing after a stop.
    // Core: v24.0.7 src/init.cpp:285-288; rpc/server.cpp:314-323
    pub fn interrupt(&self) {
        if self.stopped {
            return;
        }
        match &self.http {
            Some(http) => http.interrupt(),
            None => tracing::debug!(target: "http", "Interrupting HTTP server"),
        }
        tracing::debug!(target: "rpc", "Interrupting HTTP RPC server");
        if !self.interrupted.swap(true, Ordering::SeqCst) {
            tracing::debug!(target: "rpc", "Interrupting RPC");
        }
        if let Some(table) = &self.table {
            table.interrupt();
        }
        if let Some(rest) = &self.rest {
            rest.interrupt();
        }
    }

    /// Core's `StopHTTPRPC`, `StopREST`, `StopRPC` (which removes the cookie), `StopHTTPServer`,
    /// which also run without `-server`. Does nothing once it has returned.
    // Core: v24.0.7 src/init.cpp:330-333; httprpc.cpp:354-365; httpserver.cpp:552-591
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        tracing::debug!(target: "rpc", "Stopping HTTP RPC server");
        if let Some(http) = &self.http {
            if let Some(rpc) = &self.rpc {
                rpc.stop(http);
            }
            if let Some(rest) = &self.rest {
                rest.stop(http);
            }
        }
        tracing::debug!(target: "rpc", "Stopping RPC");
        if let Some(rpc) = &self.rpc {
            rpc.delete_cookie();
        }
        if let Some(table) = &self.table {
            table.stop();
            // Core: v24.0.7 src/init.cpp:564-570 OnRPCStopped, connected by `AppInitServers`
            tracing::debug!(target: "rpc", "RPC stopped.");
        }
        match &mut self.http {
            Some(http) => http.stop(),
            None => {
                tracing::debug!(target: "http", "Stopping HTTP server");
                tracing::debug!(target: "http", "Stopped HTTP server");
            }
        }
        self.stopped = true;
        self.table = None;
        self.http = None;
        self.rpc = None;
        self.rest = None;
    }
}

#[cfg(test)]
pub(crate) mod cl_reads_tests;
#[cfg(test)]
mod coinjoin_tests;
#[cfg(test)]
mod netactive_tests;

#[cfg(test)]
mod tests {
    use dash_consensus::validation::BlockValidationResult;
    use dash_consensus::{BlockValidationError, primitives::Header};
    use dash_params::{ChainParamsBuilder, Network as CoreNetwork, Release};

    use super::*;

    /// BL-690a: `sendmsgtopeer` copies the command up to the first NUL, as Core's
    /// `CMessageHeader` does from `m_type.c_str()`.
    // Core: v24.0.2 src/net.cpp:840; src/protocol.cpp:220-221
    #[test]
    fn msg_type_command_stops_at_the_first_nul() {
        let padded = |s: &[u8]| {
            let mut c = [0u8; 12];
            c[..s.len()].copy_from_slice(s);
            c
        };
        assert_eq!(msg_type_command("addr"), padded(b"addr"));
        assert_eq!(msg_type_command(""), [0; 12]);
        assert_eq!(msg_type_command("a\0b"), padded(b"a"));
        assert_eq!(msg_type_command("\0addr"), [0; 12]);
        assert_eq!(msg_type_command("twelve_bytes"), *b"twelve_bytes");
    }

    pub(super) mod index_store_errors;
    #[cfg(feature = "crash")]
    mod spent_reads;

    /// A spent index whose every read answers its function.
    struct OneRead(fn() -> Result<Option<dashd_indexes::SpentIndexValue>, IndexError>);

    impl dashd_indexes::IndexStatus for OneRead {
        fn summary(&self) -> dashd_indexes::IndexSummary {
            unreachable!("not read")
        }

        fn block_until_synced(&self) -> bool {
            unreachable!("not read")
        }
    }

    impl SpentIndexReader for OneRead {
        fn spent_info(
            &self,
            _: &SpentIndexKey,
        ) -> Result<Option<dashd_indexes::SpentIndexValue>, IndexError> {
            (self.0)()
        }
    }

    /// IX2-5 (d): a row that doesn't decode is Core's `Read` returning false, so no spent info;
    /// any other read failure is the `dbwrapper_error` Core throws, its text.
    // Core: v24.0.2 src/dbwrapper.h:287-327; src/index/spentindex.cpp:160-163
    #[test]
    fn a_corrupt_spent_row_is_none_and_an_io_failure_its_error() {
        let read =
            |r: OneRead| NodeSpent(Arc::new(r)).spent_info(&OutPoint::new([3; 32].into(), 1));
        let corrupt = || Err(IndexError::Corrupt("spentindex value length 3".into()));
        assert_eq!(read(OneRead(corrupt)), Ok(None));
        assert_eq!(read(OneRead(|| Ok(None))), Ok(None));
        let io = || Err(IndexError::Io("IO error: spentindex read".into()));
        assert_eq!(read(OneRead(io)), Err("index I/O: IO error: spentindex read".into()));
    }

    /// BL-683: `GetForBlock`'s errors as `getdeploymentinfo` answers them, from the stage or the
    /// walk: Core's text for a block with no signals stored, the store's for a store fault, and no
    /// panic.
    // Core: evo/mnhftx.cpp:286-290; rpc/blockchain.cpp:1729 (dashpay/dash#8098)
    #[test]
    fn get_for_block_errors_are_the_reports_errors() {
        use dash_dml::store::StoreError;

        let store = || StoreError::Read {
            what: "corrupt record mnhf/x".into(),
        };
        let hash = BlockHash::from([7; 32]);
        let cases = [
            (
                GetForBlockError::Missing(hash),
                DeploymentError::Store(format!("MNHF signals unavailable for block {hash}")),
            ),
            (GetForBlockError::Store(store()), DeploymentError::Store(store().to_string())),
        ];
        for (e, want) in cases {
            assert_eq!(get_for_block_error(&e), want, "the stage's {e}");
            assert_eq!(walk_error(&EhfReadError::new(e)), want, "the walk's");
        }
        let other = EhfReadError::new("another source's error");
        assert_eq!(walk_error(&other), DeploymentError::Store("another source's error".into()));
    }

    #[test]
    fn blocks_imported_follows_the_reindex_flag_alone() {
        use dashd_chainstate::chain::{ChainCommand, MemBlockFiles, RecordingAbort};

        use crate::chain::tests::{fresh, regtest};

        let p = regtest();
        let clock: Arc<dyn dash_clock::Clock> = Arc::new(dash_clock::MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let files = Box::new(MemBlockFiles::default());
        let mut v = crate::chain::Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
        let writer = Writer {
            chain: v.handle().clone(),
            active_tips: Weak::new(),
            signals: ValidationSignals::default(),
            prune: Prune::Off,
            server: Weak::new(),
            files: None,
            miner: None,
            coins: None,
            gbt: None,
            llmq: None,
            cl_intake: None,
            wallets: None,
            indexes: None,
            mempool: None,
            sporks: Weak::new(),
            proof_memos: Arc::default(),
        };
        let set = |importing: Option<bool>, reindex: Option<bool>| {
            let _ = v.handle().send(ChainCommand::SetLoading {
                importing,
                reindex,
            });
            let loading = v.handle().loading();
            let want =
                (importing.unwrap_or(loading.importing()), reindex.unwrap_or(loading.reindex()));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while (loading.importing(), loading.reindex()) != want {
                assert!(std::time::Instant::now() < deadline, "V applies SetLoading");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        assert!(!writer.blocks_imported());
        set(Some(true), None);
        assert!(!writer.blocks_imported(), "importing alone");
        set(None, Some(true));
        assert!(writer.blocks_imported(), "reindex and importing");
        set(Some(false), None);
        assert!(writer.blocks_imported(), "reindex alone");
        set(Some(true), Some(false));
        assert!(!writer.blocks_imported(), "importing, reindex cleared");
        set(Some(false), None);
        drop(writer);
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// V on regtest with memory files the slot's reads share, its active chain five blocks past
    /// genesis and a two-block branch off genesis, and a slot over it.
    pub(super) fn chain_with_branch()
    -> (crate::chain::Chain, Writer, Vec<Arc<Block>>, Vec<Arc<Block>>) {
        use dashd_chainstate::chain::{RecordingAbort, genesis_block};

        use crate::chain::tests::{SharedFiles, branch, fresh, imported, regtest, startup};

        let p = regtest();
        let genesis = genesis_block(&p);
        let clock: Arc<dyn dash_clock::Clock> =
            Arc::new(dash_clock::MockClock::at(i64::from(genesis.header().raw().time()) + 86_400));
        let abort = Arc::new(RecordingAbort::default());
        let files = SharedFiles::default();
        let mut v = crate::chain::Chain::start(fresh(&p, &clock, &abort, Box::new(files.clone())))
            .expect("V starts");
        startup(&mut v);
        imported(&mut v);
        let active: Vec<Arc<Block>> =
            std::iter::once(Arc::clone(&genesis)).chain(branch(&p, &genesis, 0, 5, 0)).collect();
        let fork = branch(&p, &genesis, 0, 2, 1);
        for block in active[1..].iter().chain(&fork) {
            let r = v.handle().process_block(Arc::clone(block), true, None, true).recv();
            assert!(r.is_ok_and(|r| r.accepted), "block accepted");
        }
        let writer = Writer {
            chain: v.handle().clone(),
            active_tips: Weak::new(),
            signals: ValidationSignals::default(),
            prune: Prune::Off,
            server: Weak::new(),
            files: Some(Arc::new(files)),
            miner: None,
            coins: None,
            gbt: None,
            llmq: None,
            cl_intake: None,
            wallets: None,
            indexes: None,
            mempool: None,
            sporks: Weak::new(),
            proof_memos: Arc::default(),
        };
        (v, writer, active, fork)
    }

    /// What `getrawtransaction`, `getblock`, `getblockheader`, `getblockheaders` and REST's
    /// headers read of an active block needs no turn on V: it comes while V is busy, and is what
    /// V says. A branch block is V's to answer. After a ChainLock, a spork or an invalidated tip
    /// the next read has the new facts.
    #[test]
    fn an_active_blocks_facts_do_not_wait_for_v() {
        use dash_chain::IndexAccess as _;
        use dash_evo::spork::SporkId;

        use super::cl_reads_tests::{hold_v, lock_at};

        let (mut v, mut writer, active, fork) = chain_with_branch();
        let clock = Arc::new(dash_clock::MockClock::at(1_700_000_000));
        let key = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";
        let args = crate::init::test_args(&[key]);
        let p = crate::chain::tests::regtest();
        let sporks = crate::sporks::spork_manager(&args, &p, clock).unwrap();
        let of_v: Vec<_> = active.iter().map(|b| writer.header_facts(&b.hash()).unwrap()).collect();
        writer.sporks = Arc::downgrade(&sporks);
        let slot = ChainSlot::default();
        slot.attach_sporks(&sporks);
        slot.attach(&writer.chain, &writer.signals, None, None, None);
        let (chainman, state) = (slot.chainman().unwrap(), slot.chain_state().unwrap());
        let entry = |block: &Arc<Block>| {
            let reader = writer.chain.reader();
            reader.entry(reader.lookup(&block.hash()).unwrap()).unwrap()
        };
        // Each block's height, confirmations, successor and ChainLock on a chain of `active`.
        let check = |active: &[Arc<Block>], locked: Option<usize>| {
            let all = state.headers_from(&active[0].hash(), 2000).unwrap();
            assert_eq!(all.len(), active.len());
            assert_eq!(chainman.active_headers(&active[0].hash(), 2000), all);
            for (height, block) in active.iter().enumerate() {
                let facts = writer.published_facts(&entry(block)).unwrap();
                assert_eq!(facts, all[height]);
                assert_eq!(facts.height as usize, height);
                assert_eq!(facts.confirmations as usize, active.len() - height);
                assert_eq!(facts.next, active.get(height + 1).map(|b| b.hash()));
                assert_eq!(facts.chainlock, locked.is_some_and(|l| height <= l), "{height}");
            }
        };
        check(&active, None);
        for block in &fork {
            assert_eq!(writer.published_facts(&entry(block)), None);
            let facts = writer.header_facts(&block.hash()).unwrap();
            assert_eq!(facts.confirmations, -1);
            assert_eq!(state.headers_from(&block.hash(), 5).unwrap(), [facts]);
            assert!(chainman.active_headers(&block.hash(), 5).is_empty());
        }

        let release = hold_v(&writer.chain);
        for (block, facts) in active.iter().zip(&of_v) {
            assert_eq!(chainman.header_facts(&block.hash()).as_ref(), Some(facts));
            let (found, read) = writer.read_block(&block.hash()).unwrap();
            assert_eq!((&found, read.hash()), (facts, block.hash()));
            let has_undo = writer.chain.reader().undo_pos(entry(block).id).is_some();
            assert_eq!(writer.read_undo(&block.hash()).is_ok(), has_undo);
        }
        for (from, count) in (0..active.len()).flat_map(|from| [(from, 1), (from, 3), (from, 2000)])
        {
            let (hash, last) = (active[from].hash(), active.len().min(from + count));
            assert_eq!(state.headers_from(&hash, count).unwrap(), of_v[from..last]);
            assert_eq!(chainman.active_headers(&hash, count as u32), of_v[from..last]);
        }
        assert!(writer.header_facts(&BlockHash::from([7; 32])).is_none());
        drop(release);

        let lock = lock_at(3, active[3].hash());
        writer.chain.record_chainlock(lock, dash_num::Hash256::from([1; 32]), None).recv().unwrap();
        check(&active, None);
        sporks.update_spork(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0).unwrap();
        check(&active, Some(3));
        writer.invalidate_block(active[5].hash()).unwrap();
        check(&active[..5], Some(3));
        assert_eq!(writer.published_facts(&entry(&active[5])), None);
        drop((writer, chainman, state, slot));
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// The raw read shares `getblock`'s turn: its bytes are the stored ones, here
    /// `core_serialize` of the decode path's block, for active and branch blocks; a block the
    /// index doesn't have is not found, and a slot without files reads none.
    // Core: v24.0.3 src/rest.cpp:323-343
    #[test]
    fn read_block_bytes_are_the_stored_bytes_at_getblocks_position() {
        use dash_consensus::CoreSerialize as _;

        let (mut v, writer, active, fork) = chain_with_branch();
        for block in active.iter().chain(&fork) {
            let raw = writer.read_block_bytes(&block.hash()).expect("the record");
            let (_, decoded) = writer.read_block(&block.hash()).expect("the block");
            assert_eq!(raw, decoded.core_serialize());
            assert_eq!(raw, block.core_serialize());
        }
        let unknown = BlockHash::from([7; 32]);
        assert_eq!(writer.read_block_bytes(&unknown), Err(BlockReadError::NotFound));
        let no_files = Writer {
            files: None,
            ..writer.clone()
        };
        assert_eq!(no_files.read_block_bytes(&active[1].hash()), Err(BlockReadError::NotOnDisk));
        drop((writer, no_files));
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// The window's ends and extremes are those of the block and the ancestors asked for, on the
    /// chain of the tip it is read from, whatever the caller's count.
    // Core: v24.0.7 src/rpc/mining.cpp:66-110
    #[test]
    fn active_window_folds_the_blocks_behind_a_height() {
        let (mut v, writer, active, _) = chain_with_branch();
        let reader = writer.chain.reader();
        let tip = reader.lookup(&active[5].hash()).unwrap();
        let entry = |h: usize| reader.entry(reader.lookup(&active[h].hash()).unwrap()).unwrap();
        for (height, back, last) in [
            (None, Back::Blocks(2), 3),
            (Some(4), Back::Blocks(1), 3),
            (Some(4), Back::Blocks(u32::MAX), 0),
            (None, Back::LastChange(4), 3),
            (Some(0), Back::Blocks(120), 0),
        ] {
            let got = super::active_window(reader, tip, height, back).unwrap();
            let at = height.unwrap_or(5) as usize;
            let times: Vec<u32> = (last..=at).map(|h| entry(h).header.time()).collect();
            let want = Window {
                height: at as u32,
                bits: entry(at).header.bits(),
                work: entry(at).chain_work - entry(last).chain_work,
                min_time: *times.iter().min().unwrap(),
                max_time: *times.iter().max().unwrap(),
            };
            assert_eq!(got, (5, Some(want)), "{height:?} {back:?}");
        }
        let past = super::active_window(reader, tip, Some(6), Back::Blocks(1)).unwrap();
        assert_eq!(past, (5, None));
        drop(writer);
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// The headers walk: `hash` and its active successors with their facts, at most `count`,
    /// stopping at the tip; a branch block or an unknown hash gives none.
    // Core: v24.0.3 src/rest.cpp:244-262
    #[test]
    fn active_headers_walks_forward_on_the_active_chain() {
        let (mut v, writer, active, fork) = chain_with_branch();
        let hashes = |from: &Arc<Block>, count| {
            let walk = writer.active_headers(&from.hash(), count);
            for f in &walk {
                assert_eq!(writer.header_facts(&f.hash).as_ref(), Some(f));
            }
            walk.iter().map(|f| f.height).collect::<Vec<_>>()
        };
        assert_eq!(hashes(&active[0], 1), [0]);
        assert_eq!(hashes(&active[0], 3), [0, 1, 2]);
        assert_eq!(hashes(&active[0], 2000), [0, 1, 2, 3, 4, 5]);
        assert_eq!(hashes(&active[4], 5), [4, 5]);
        assert_eq!(hashes(&active[5], 2000), [5]);
        let walk = writer.active_headers(&active[1].hash(), 2);
        let want: Vec<BlockHash> = active[1..3].iter().map(|b| b.hash()).collect();
        assert_eq!(walk.iter().map(|f| f.hash).collect::<Vec<_>>(), want);
        assert_eq!(walk[0].next, Some(active[2].hash()));
        for block in &fork {
            assert!(writer.header_facts(&block.hash()).is_some(), "the branch is indexed");
            assert_eq!(hashes(block, 5), Vec::<u32>::new());
        }
        assert!(writer.active_headers(&BlockHash::from([7; 32]), 5).is_empty());
        drop(writer);
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// `FindEarliestAtLeast` on V's active chain: a block's own time max finds it, a second
    /// later finds the next block, any time up to genesis's finds genesis, and a time past the
    /// tip's, or no time, finds none. The window's heights are the chain's policy.
    // Core: v24.0.2 src/chain.cpp:72-77; src/rpc/blockchain.cpp:1105-1126
    #[test]
    fn prune_window_finds_the_earliest_block_at_least_the_time() {
        use dashd_chainstate::chain::{MemBlockFiles, RecordingAbort, genesis_block};

        use crate::chain::tests::{branch, fresh, imported, regtest, startup};

        let p = regtest();
        let genesis = genesis_block(&p);
        let clock: Arc<dyn dash_clock::Clock> =
            Arc::new(dash_clock::MockClock::at(i64::from(genesis.header().raw().time()) + 86_400));
        let abort = Arc::new(RecordingAbort::default());
        let files = Box::new(MemBlockFiles::default());
        let mut v = crate::chain::Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
        startup(&mut v);
        imported(&mut v);
        for block in branch(&p, &genesis, 0, 5, 0) {
            let r = v.handle().process_block(block, true, None, true).recv();
            assert!(r.is_ok_and(|r| r.accepted), "block accepted");
        }
        let times = v.handle().query(|q| {
            let reader = q.chain.reader();
            let (tip, _) = q.chain.private_tip().expect("a tip");
            let at =
                |h| reader.entry(reader.ancestor(tip.id, h).expect("active")).expect("indexed");
            (0..=tip.height).map(|h| i64::from(at(h).time_max)).collect::<Vec<_>>()
        });
        let times = times.recv().expect("V answers");
        assert!(times.windows(2).all(|t| t[0] < t[1]), "distinct, increasing: {times:?}");
        let tip = times.len() - 1;
        assert_eq!(tip, 5);

        let writer = Writer {
            chain: v.handle().clone(),
            active_tips: Weak::new(),
            signals: ValidationSignals::default(),
            prune: Prune::Manual,
            server: Weak::new(),
            files: None,
            miner: None,
            coins: None,
            gbt: None,
            llmq: None,
            cl_intake: None,
            wallets: None,
            indexes: None,
            mempool: None,
            sporks: Weak::new(),
            proof_memos: Arc::default(),
        };
        let earliest = |time: Option<i64>| {
            let window = writer.prune_window(time).expect("V answers");
            assert_eq!(window.height as usize, tip);
            assert_eq!(window.prune_after_height, p.policy.prune_after_height);
            assert_eq!(window.min_blocks_to_keep, p.policy.min_blocks_to_keep);
            window.earliest.map(|h| h as usize)
        };
        for (k, &time) in times.iter().enumerate() {
            assert_eq!(earliest(Some(time)), Some(k), "block {k}'s own time max");
            let next = (k < tip).then_some(k + 1);
            assert_eq!(earliest(Some(time + 1)), next, "past block {k}'s");
        }
        assert_eq!(earliest(Some(0)), Some(0));
        assert_eq!(earliest(None), None);
        drop(writer);
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// RP1a D68 (BL-701): the commands' process flag is the published view's committed scheme
    /// (`ChainView::bls`), not SB4's height rule at the tip (`ChainReadSnapshot::bls`).
    // Core: bls/bls.cpp:18, node/chainstate.cpp:429-431
    #[test]
    fn the_published_flag_is_the_views_committed_scheme() {
        use dash_consensus::BlsCtx;
        use dashd_chainstate::chain::{MemBlockFiles, RecordingAbort};

        use crate::chain::tests::{fresh, regtest};

        let p = regtest();
        let clock: Arc<dyn dash_clock::Clock> = Arc::new(dash_clock::MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let files = Box::new(MemBlockFiles::default());
        let mut v = crate::chain::Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
        for (committed, rule) in [(BlsCtx::LEGACY, BlsCtx::BASIC), (BlsCtx::BASIC, BlsCtx::LEGACY)]
        {
            let mut view = ChainView::clone(&v.handle().view());
            let mut snap = (*view.snap).clone();
            snap.bls = rule;
            (view.bls, view.snap) = (committed, Arc::new(snap));
            let published = Published {
                view: Arc::new(view),
                reader: v.handle().reader().clone(),
            };
            assert_eq!(published.bls(), committed);
        }
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    /// "completed" follows a started walk whether it succeeded or failed (an interruption
    /// unwinds through Core's timer), and nothing follows a walk that never started.
    // Core: rpc/blockchain.cpp:3184; logging/timer.h
    #[test]
    fn the_dump_timer_completes_after_a_started_walk_whatever_its_result() {
        let started = || Mutex::new(Some(("dump".to_owned(), Instant::now())));
        for result in [Ok(()), Err(TxOutSetError::Interrupted), Err(TxOutSetError::Unwritable)] {
            let timer = started();
            let mut lines = Vec::new();
            assert_eq!(finish_dump_timer(&timer, result, |l| lines.push(l)), result);
            assert_eq!(lines.len(), 1, "{result:?}");
            assert!(lines[0].starts_with("dump completed ("), "{}", lines[0]);
            assert!(timer.lock().unwrap().is_none(), "taken");
        }
        let mut lines = Vec::new();
        let never = Mutex::new(None);
        let failed: Result<(), _> = Err(TxOutSetError::Unreadable);
        assert_eq!(finish_dump_timer(&never, failed, |l| lines.push(l)), failed);
        assert!(lines.is_empty(), "no walk, no line");
    }

    /// The catcher keeps each `BlockState` as `BIP22ValidationResult` reads it: the invalid
    /// state whole (its reason and debug message) and the error's message (review r1 m1).
    #[test]
    fn the_catcher_keeps_each_state_of_its_block() {
        let p = ChainParamsBuilder::new(CoreNetwork::Regtest, Release::V24_0).build().unwrap();
        let block = dashd_chainstate::chain::genesis_block(&Arc::new(p));
        let invalid = BlockValidationError::new(BlockValidationResult::Consensus, "bad-cb-amount")
            .with_debug("coinbase pays too much");
        for (state, caught) in [
            (BlockState::Valid, ValidationState::Valid),
            (BlockState::Invalid(invalid.clone()), ValidationState::Invalid(invalid)),
            (
                BlockState::Error("System error: disk full".into()),
                ValidationState::Error("System error: disk full".into()),
            ),
        ] {
            let sc = Arc::new(StateCatcher::new(block.hash()));
            Catcher(Arc::clone(&sc)).block_checked(&block, &state, false);
            assert_eq!(sc.state(), Some(caught), "{state:?}");
        }
        // Another block's check is not this catcher's.
        let other = dash_consensus::Block::new(
            Header::new({
                let base = *block.header().raw();
                dash_primitives::BlockHeader::new(
                    base.version(),
                    base.prev_hash(),
                    base.merkle_root(),
                    base.time(),
                    base.bits(),
                    1,
                )
            }),
            block.txs().to_vec(),
        );
        let sc = Arc::new(StateCatcher::new(block.hash()));
        Catcher(Arc::clone(&sc)).block_checked(&other, &BlockState::Valid, false);
        assert_eq!(sc.state(), None);
    }

    /// BL-695: `sporkupdate` over the node's `sporkman` with Core's functional-test `-sporkkey`
    /// on regtest, the clock moved by `setmocktime`. Two updates at the same adjusted time both
    /// succeed, the second signed one second after the first (v24.0.3); each relays its stored
    /// spork's hash once. An update whose next signed time is more than 2h past the adjusted time
    /// is null and stores and relays nothing; one exactly 2h ahead succeeds.
    // Core: v24.0.2 src/rpc/node.cpp:207-245; v24.0.3 src/spork.cpp:138-173
    #[test]
    fn sporkupdate_signs_through_the_nodes_sporkman() {
        use dash_evo::spork::{SporkHash, SporkId, spork_hash};

        #[derive(Default)]
        struct Relayed(Mutex<Vec<SporkHash>>);
        impl SporkRelay for Relayed {
            fn relay_spork(&self, hash: &SporkHash) -> Option<()> {
                self.0.lock().unwrap().push(*hash);
                Some(())
            }
        }

        const T: i64 = 1_700_000_000;
        let (logger, _) = crate::init::test_logger();
        let scheduler = Scheduler::new();
        let clock = Arc::new(MockClock::new());
        let table = control_table(
            &logger,
            &Arc::new(ShutdownState::new()),
            &clock,
            (true, &scheduler),
            &Arc::default(),
            &Arc::default(),
        );
        let args = crate::init::test_args(&[
            "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        ]);
        let p = crate::chain::tests::regtest();
        let sporks = crate::sporks::spork_manager(&args, &p, Arc::clone(&clock) as _).unwrap();
        let slot = Arc::new(SyncSlot::default());
        slot.attach_sporks(&sporks);
        let relayed = Arc::new(Relayed::default());
        dashd_rpc::dash::register_dash_commands(
            &table,
            Arc::clone(&slot) as _,
            Arc::clone(&slot) as _,
            Arc::clone(&relayed) as _,
        );
        table.start();
        table.set_warmup_finished();
        let rpc = |method: &str, params: String| {
            crate::chain::tests::rpc(&table, method, &params).unwrap()
        };
        let update = |id: SporkId, value: i64| {
            let name = dash_evo::spork::def_of(id).unwrap().name;
            rpc("sporkupdate", format!(r#"["{name}",{value}]"#))
        };
        let stored = |id: SporkId| {
            let spork = sporks.active_sporks().into_iter().find(|s| s.spork_id() == id.0).unwrap();
            (spork.value(), spork.time_signed(), spork_hash(&spork))
        };
        let relays = || relayed.0.lock().unwrap().clone();

        rpc("setmocktime", format!("[{T}]"));
        let chainlocks = SporkId::SPORK_19_CHAINLOCKS_ENABLED;
        assert_eq!(update(chainlocks, 0), r#""success""#);
        let (value, first, h1) = stored(chainlocks);
        assert_eq!((value, first), (0, T));
        assert_eq!(update(chainlocks, 1), r#""success""#);
        let (value, second, h2) = stored(chainlocks);
        assert_eq!((value, second), (1, T + 1), "signed one second after the first");
        assert_eq!(relays(), [h1, h2]);
        assert!(rpc("spork", r#"["show"]"#.into()).contains(r#""SPORK_19_CHAINLOCKS_ENABLED":1,"#));

        let pose = SporkId::SPORK_23_QUORUM_POSE;
        assert_eq!(update(pose, 5), r#""success""#);
        let (_, at, h3) = stored(pose);
        assert_eq!(at, T);
        rpc("setmocktime", format!("[{}]", T - 7200));
        assert_eq!(update(pose, 6), "null", "T + 1 is 2h and 1s ahead");
        assert_eq!(stored(pose), (5, T, h3), "the refused update stored nothing");
        assert_eq!(relays(), [h1, h2, h3], "the refused update relayed nothing");
        rpc("setmocktime", format!("[{}]", T - 7199));
        assert_eq!(update(pose, 6), r#""success""#, "exactly 2h ahead is allowed");
        let (value, at, h4) = stored(pose);
        assert_eq!((value, at), (6, T + 1));
        assert_eq!(relays(), [h1, h2, h3, h4]);
    }

    /// SPV mode's table holds the control and util commands and nothing that reads the
    /// chainstate, the network or the mempool, which answer method not found.
    #[test]
    fn the_spv_table_has_only_the_mode_independent_commands() {
        use dashd_rpc::protocol::RPC_METHOD_NOT_FOUND;
        use dashd_rpc::request::JsonRpcRequest;

        let (logger, _) = crate::init::test_logger();
        let scheduler = Scheduler::new();
        let table = spv_command_table(
            &crate::chain::tests::regtest(),
            &logger,
            &Arc::new(ShutdownState::new()),
            &Arc::new(MockClock::new()),
            (true, &scheduler),
        );
        let control = [
            "debug",
            "echo",
            "echoipc",
            "echojson",
            "getmemoryinfo",
            "getrpcinfo",
            "help",
            "logging",
            "mockscheduler",
            "setmocktime",
            "stop",
            "uptime",
        ];
        let util = [
            "createmultisig",
            "deriveaddresses",
            "getdescriptorinfo",
            "signmessagewithprivkey",
            "validateaddress",
            "verifymessage",
        ];
        let raw = ["createrawtransaction", "decoderawtransaction", "decodescript"];
        let mut want: Vec<_> =
            control.iter().chain(&util).chain(&raw).map(|c| (*c).to_owned()).collect();
        want.sort();
        assert_eq!(table.list_commands(), want);
        table.start();
        table.set_warmup_finished();
        for method in ["getblockcount", "getpeerinfo", "getmempoolinfo", "getblocktemplate"] {
            let request = JsonRpcRequest {
                method: method.into(),
                ..Default::default()
            };
            let e = table.execute(&request).unwrap_err();
            assert_eq!(e.code(), RPC_METHOD_NOT_FOUND, "{method}");
        }
        table.interrupt();
    }

    /// A coins cache over an empty probe engine, at block 7.
    fn coins_cell() -> Arc<Mutex<CoinsCache<dashd_store::MemoryEngine>>> {
        use dashd_chainstate::coins::{CoinsBudget, Ratio, Salt};
        use dashd_chainstate::store::{
            CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, RecordingSink,
        };

        let engine = dashd_store::MemoryEngine::new(&CHAINSTATE_SCHEMA);
        let sink = Arc::new(RecordingSink::default());
        let db = Arc::new(GuardedEngine::new(engine, GlobalFailStop::default(), sink));
        let budget = CoinsBudget::new(2 << 20, 0, Ratio::HALF, 0);
        let mut cache = CoinsCache::new(db, budget, Salt::fixed(7), None);
        cache.set_best_block(Some(BlockRef {
            id: BlockId(7),
            hash: BlockHash::from([7; 32]),
            height: 7,
        }));
        Arc::new(Mutex::new(cache))
    }

    /// An outpoint the cache has no coin for.
    fn no_coin() -> OutPoint {
        OutPoint::new(dash_primitives::TxHash::from([1; 32]), 0)
    }

    /// gettxout's coins read on a cell a panicked V left poisoned answers D9's fatal error in
    /// every build, without the debug assert (RP1a-2b r1 Sol n-2).
    #[test]
    fn a_poisoned_coins_cell_answers_aborted() {
        let cell = coins_cell();
        let read = coins_read(Arc::clone(&cell));
        let (coin, best) = read(&no_coin()).expect("a free cell reads");
        assert_eq!((coin, best.height), (None, 7));
        let held = Arc::clone(&cell);
        let panicked = std::thread::spawn(move || {
            let _coins = held.lock().unwrap();
            panic!("V panics holding the coins cache");
        });
        assert!(panicked.join().is_err());
        let error = dashd_rpc::protocol::RpcError::from(read(&no_coin()).unwrap_err());
        assert_eq!(
            error.to_object().write(),
            r#"{"code":-20,"message":"Error: A fatal internal error occurred"}"#
        );
    }

    /// A cell held outside V's turn, which no holder does (each takes it on V's thread), trips
    /// the debug assert; a release build answers D9's fatal error rather than reading it.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "the coins cache is held outside V's turn")
    )]
    fn a_held_coins_cell_answers_aborted_in_release() {
        let cell = coins_cell();
        let read = coins_read(Arc::clone(&cell));
        let _held = cell.lock().unwrap();
        assert!(matches!(read(&no_coin()), Err(Aborted)));
    }

    /// A pool holding one transaction, by txid.
    fn pool_with_tx() -> (Arc<NodeMempool>, dash_primitives::Transaction) {
        use dash_primitives::{Transaction, TxIn, TxOut, TxType};
        use dashd_mempool::pool::EntryMetadata;

        let input = TxIn::new(no_coin(), vec![].into(), u32::MAX);
        let output = TxOut::from_duffs(1, vec![0x51].into());
        let raw = Transaction::new(2, TxType::new(0), vec![input], vec![output], 0, vec![]);
        let node = Arc::new(NodeMempool::new(
            Default::default(),
            Default::default(),
            Arc::new(dash_clock::SystemClock),
        ));
        let pool = node.pool();
        let mut state = pool.write();
        let tx = Arc::new(dash_consensus::Tx::new(raw.clone()));
        let entry = state.new_entry(tx, EntryMetadata::default());
        state.add_unchecked(entry, &dash_dml::MnList::default_pre_dip3());
        pool.publish_usage(&state);
        drop(state);
        (node, raw)
    }

    /// getutxos' read is one V turn over the coins cache and V's tip. With the pool, an outpoint
    /// a pool transaction spends is a miss, the transaction's output a coin at `MEMPOOL_HEIGHT`
    /// and an index past its outputs none; a pool not attached reads as empty, and a slot with
    /// no chain is aborted.
    // Core: v24.0.3 src/rest.cpp:905-931; v24.0.2 src/txmempool.cpp:1954-1975
    #[test]
    fn utxos_read_the_coins_tip_and_the_pool_in_one_turn() {
        use dash_primitives::TxOut;
        use dashd_chainstate::chain::{MemBlockFiles, RecordingAbort, genesis_block};
        use dashd_chainstate::coins::CoinSrc;
        use dashd_mempool::accept::view::MEMPOOL_HEIGHT;

        use crate::chain::tests::{fresh, imported, regtest, startup};

        let p = regtest();
        let clock: Arc<dyn dash_clock::Clock> = Arc::new(dash_clock::MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let files = Box::new(MemBlockFiles::default());
        let mut v = crate::chain::Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
        startup(&mut v);
        imported(&mut v);
        let cell = coins_cell();
        let (spent, kept) = (no_coin(), OutPoint::new(TxHash::from([2; 32]), 1));
        for (out, value) in [(spent, 5), (kept, 6)] {
            let output = TxOut::from_duffs(value, vec![0x51].into());
            let coin = CoinSrc::Output {
                out: &output,
                height: 3,
                coinbase: false,
            };
            cell.lock().unwrap().add(&OutPointKey::new(&out), coin, false).unwrap();
        }
        let (pool, raw) = pool_with_tx();
        let txid = dash_consensus::Tx::new(raw).txid();
        let outs = [kept, spent, OutPoint::new(txid, 0), OutPoint::new(txid, 1), no_coin_at(9)];
        let coin = |value, height| Some(Coin::new(value, &[0x51], height, false));

        let slot = ChainSlot::default();
        assert_eq!(slot.utxos(&outs, false), Err(Aborted), "no chain");
        let signals = ValidationSignals::default();
        slot.attach(v.handle(), &signals, None, None, Some(coins_read(Arc::clone(&cell))));
        let chain_only = vec![coin(6, 3), coin(5, 3), None, None, None];
        let want = |coins| UtxoRead {
            height: 0,
            hash: genesis_block(&p).hash(),
            coins,
        };
        assert_eq!(slot.utxos(&outs, false), Ok(want(chain_only.clone())));
        assert_eq!(slot.utxos(&outs, true), Ok(want(chain_only.clone())), "no pool yet");
        assert_eq!(slot.find_coins(&outs), Some(Ok(chain_only.clone())), "no pool yet");
        slot.attach_mempool(Arc::clone(&pool));
        assert_eq!(slot.utxos(&outs, false), Ok(want(chain_only)), "the pool unread");
        let pooled = vec![coin(6, 3), None, coin(1, MEMPOOL_HEIGHT), None, None];
        assert_eq!(slot.utxos(&outs, true), Ok(want(pooled.clone())));
        let found = vec![coin(6, 3), coin(5, 3), coin(1, MEMPOOL_HEIGHT), None, None];
        assert_eq!(slot.find_coins(&outs), Some(Ok(found)), "FindCoins asks no isSpent");
        assert_eq!(dashd_rpc::blockchain::MEMPOOL_HEIGHT, MEMPOOL_HEIGHT);
        let txouts: Vec<_> = outs.iter().map(|out| slot.pooled_txout(out).unwrap()).collect();
        assert!(txouts.iter().flatten().all(|c| c.best_block == genesis_block(&p).hash()));
        assert_eq!(txouts.into_iter().map(|c| c.map(|c| c.coin)).collect::<Vec<_>>(), pooled);
        assert_eq!(
            slot.chain_state().unwrap().active_window(None, Back::Blocks(0)).unwrap().pooled,
            1
        );
        slot.detach();
        assert_eq!(slot.utxos(&outs, true), Err(Aborted), "detached");
        assert_eq!(slot.find_coins(&outs), None, "detached");
        assert_eq!(slot.pooled_txout(&kept), Err(Aborted), "detached");

        let failing = ChainSlot::default();
        failing.attach(v.handle(), &signals, None, None, Some(Arc::new(|_| Err(Aborted))));
        failing.attach_mempool(pool);
        assert_eq!(failing.pooled_txout(&spent), Err(Aborted), "GetCoin before isSpent");
        assert_eq!(failing.utxos(&[spent], true), Ok(want(vec![None])), "isSpent before GetCoin");
        let created = failing.pooled_txout(&outs[2]).unwrap().expect("the pool's own output");
        assert_eq!(created.coin.height(), MEMPOOL_HEIGHT);
        failing.detach();
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
    }

    fn no_coin_at(n: u32) -> OutPoint {
        OutPoint::new(dash_primitives::TxHash::from([1; 32]), n)
    }

    /// What `finish_spv_shutdown` makes again after a panic: "Interrupting RPC" is logged once, as
    /// Core's once guard does, and a finished stop is neither interrupted nor stopped again.
    // Core: v24.0.7 src/rpc/server.cpp:314-336
    #[test]
    fn a_finished_stop_of_the_servers_logs_nothing_more() {
        let logger = Arc::new(Logger::new());
        logger.set_options(crate::logging::LogOptions {
            log_timestamps: false,
            ..Default::default()
        });
        logger.set_log_level(crate::logging::Level::Debug);
        logger.enable_category(crate::logging::LogFlags::ALL);
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        logger.push_back_callback(move |s| sink.lock().unwrap().push(s.trim_end().to_owned()));
        assert!(logger.start_logging());
        let logged = |f: &mut dyn FnMut()| {
            lines.lock().unwrap().clear();
            crate::logging::tests::with_tracing(&logger, f);
            std::mem::take(&mut *lines.lock().unwrap())
        };
        let mut servers = Servers::default();
        let http = ["[http] Interrupting HTTP server", "[rpc] Interrupting HTTP RPC server"];
        let first = [&http[..], &["[rpc] Interrupting RPC"]].concat();
        assert_eq!(logged(&mut || servers.interrupt()), first);
        assert_eq!(logged(&mut || servers.interrupt()), http);
        assert_eq!(
            logged(&mut || servers.stop()),
            [
                "[rpc] Stopping HTTP RPC server",
                "[rpc] Stopping RPC",
                "[http] Stopping HTTP server",
                "[http] Stopped HTTP server"
            ]
        );
        assert!(logged(&mut || servers.interrupt()).is_empty());
        assert!(logged(&mut || servers.stop()).is_empty());
    }

    /// `-rest` is accepted and off by default (`DEFAULT_REST_ENABLE`): REST answers on the RPC
    /// port, unauthenticated, only when it is on; off, a REST URI is the HTTP server's 404.
    // Core: v24.0.3 src/init.cpp:187, :1000; src/httpserver.cpp:322-338
    #[test]
    fn rest_answers_only_when_it_is_on() {
        use std::io::{Read as _, Write as _};

        let (logger, _) = crate::init::test_logger();
        let ui = Ui::new(Arc::clone(&logger));
        let shutdown = Arc::new(ShutdownState::new());
        let params = crate::chain::tests::regtest();
        let slot = Arc::new(ChainSlot::default());
        let status = |servers: &Servers| {
            let a =
                *servers.http.as_ref().unwrap().local_addrs().iter().find(|a| a.is_ipv4()).unwrap();
            let mut stream = std::net::TcpStream::connect(a).unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
            let request = "GET /rest/getutxos.json HTTP/1.1\r\nConnection: close\r\n\r\n";
            stream.write_all(request.as_bytes()).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            let (head, body) = reply.split_once("\r\n\r\n").unwrap();
            format!("{} {body}", head.lines().next().unwrap())
        };
        for (arg, on) in [(None, false), (Some("-rest=0"), false), (Some("-rest"), true)] {
            let argv: Vec<&str> = std::iter::once("-rpcport=0").chain(arg).collect();
            let args = crate::init::test_args(&argv);
            assert_eq!(crate::init::support::unsupported_option(&args), None);
            let scheduler = Scheduler::new();
            let clock = Arc::new(MockClock::new());
            let table = spv_command_table(&params, &logger, &shutdown, &clock, (true, &scheduler));
            let mut servers = Servers::default();
            servers
                .start(&ui, &args, &table, &shutdown, (&slot, &params))
                .unwrap_or_else(|_| panic!("{arg:?}: the servers start"));
            servers.set_warmup_finished();
            let want = match on {
                true => "HTTP/1.1 400 Bad Request Error: empty request\r\n",
                false => "HTTP/1.1 404 Not Found ",
            };
            assert_eq!(status(&servers), want, "{arg:?}");
            servers.interrupt();
            servers.stop();
        }
    }

    /// IX1-f-tx2: without a block `GetTransaction` answers from the node's pool, with no block
    /// hash; an unattached or detached pool is a miss; with a block the pool is skipped.
    // Core: v24.0.0 src/node/transaction.cpp:128-131
    #[test]
    fn get_transaction_reads_the_attached_pool_only_without_a_block() {
        let (pool, raw) = pool_with_tx();
        let txid = dash_consensus::Tx::new(raw.clone()).txid();
        let slot = ChainSlot::default();
        assert!(slot.get_transaction(None, &txid).is_none(), "no pool before step 7");
        slot.attach_mempool(pool);
        let (tx, block) = slot.get_transaction(None, &txid).expect("a mempool hit");
        assert_eq!((*tx == raw, block), (true, None));
        assert!(slot.get_transaction(None, &TxHash::from([9; 32])).is_none());
        let block = BlockHash::from([3; 32]);
        assert!(slot.get_transaction(Some(&block), &txid).is_none(), "a block skips the pool");
        slot.detach();
        assert!(slot.get_transaction(None, &txid).is_none(), "shutdown detaches the pool");
    }

    /// Before the InstantSend manager is attached, `getislocks` answers no-manager; once attached,
    /// `lock_by_txid` and `getislocks` return a stored lock, drop a stored lock whose
    /// `SerializeHash` does not match its indexed hash as `"None"`, and map a store read failure
    /// to `RPC_MISC_ERROR`.
    // Core: v24.0.6 src/rpc/rawtransaction.cpp:613-693; src/rpc/server_util.cpp:126-132;
    // Core: v24.0.6 src/instantsend/instantsend.cpp:427-434; src/instantsend/db.cpp:265-303
    #[test]
    fn getislocks_checks_manager_drops_mismatched_hash_and_maps_read_errors() {
        use dash_evo::locks::{isdlock_bytes, isdlock_hash};
        use dash_kv::{Commit, ErrorKind, KvBatch as _, KvEngine as _, MemoryEngine, StoreError};
        use dash_pkc::bls::BlsSigBytes;
        use dashd_locks::is::IsGate;
        use dashd_locks::is::db::{IS, IsDb, SCHEMA};
        use dashd_locks::is::seams::InMemoryIsStore;
        use dashd_rpc::UniValue;
        use dashd_rpc::protocol::{RPC_INTERNAL_ERROR, RPC_MISC_ERROR};
        use dashd_rpc::request::JsonRpcRequest;

        let p = crate::chain::tests::regtest();
        let clock = Arc::new(MockClock::new());
        let slot = Arc::new(ChainSlot::default());
        let (logger, _) = crate::init::test_logger();
        let scheduler = Scheduler::new();
        let table = command_table(
            &p,
            &logger,
            &Arc::new(ShutdownState::new()),
            &clock,
            (true, &scheduler),
            &slot,
            &Arc::default(),
            &Arc::default(),
            &Arc::default(),
            Default::default(),
            PathBuf::new(),
        );
        table.start();
        table.set_warmup_finished();
        let call = |params: &str| {
            table.execute(&JsonRpcRequest {
                method: "getislocks".into(),
                params: UniValue::read(params.as_bytes()).expect("JSON"),
                ..Default::default()
            })
        };

        assert!(!slot.has_manager());
        let err = call("[[]]").unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert_eq!(
            err.to_object().write(),
            r#"{"code":-32603,"message":"Node InstantSend manager not found"}"#
        );

        let engine = Arc::new(MemoryEngine::new(&SCHEMA));
        let db = Arc::new(IsDb::open(Arc::clone(&engine)).expect("open isdb"));
        let make_lock = |tag: u8| {
            IsdLock::new(
                1,
                vec![OutPoint::new(TxHash::from([tag.wrapping_add(1); 32]), u32::from(tag))],
                TxHash::from([tag; 32]),
                BlockHash::from([tag.wrapping_add(2); 32]),
                BlsSigBytes::from([tag.wrapping_add(3); 96]),
            )
        };
        let good = make_lock(0x11);
        db.write_new(&isdlock_hash(&good), &good).expect("write good lock");

        // Index `bad` under a wrong lock hash so `SerializeHash(*lock) != hash` (db.cpp:279).
        let bad = make_lock(0x22);
        let wrong_hash = [0xee; 32];
        assert_ne!(isdlock_hash(&bad), wrong_hash);
        let mut batch = engine.batch();
        batch.put(IS, &[b"\x05is_tx".as_slice(), bad.txid().as_bytes()].concat(), &wrong_hash);
        batch.put(IS, &[b"\x04is_i".as_slice(), &wrong_hash].concat(), &isdlock_bytes(&bad));
        engine.write(batch, Commit::Buffered).expect("write mismatched row");
        // The same raw rows under the lock's own hash are read back.
        let control = make_lock(0x33);
        let control_hash = isdlock_hash(&control);
        batch = engine.batch();
        batch.put(
            IS,
            &[b"\x05is_tx".as_slice(), control.txid().as_bytes()].concat(),
            &control_hash,
        );
        batch.put(IS, &[b"\x04is_i".as_slice(), &control_hash].concat(), &isdlock_bytes(&control));
        engine.write(batch, Commit::Buffered).expect("write control rows");

        let gate: dashd_locks::is::chain::GateSource = Arc::new(|| IsGate::new(true, false, false));
        let manager = Arc::new(IsManager::new(db as _, Arc::clone(&gate), Arc::clone(&clock) as _));
        slot.attach_instantsend(manager);
        assert!(slot.has_manager());
        assert_eq!(slot.lock_by_txid(&good.txid()).unwrap(), Some(good.clone()));
        assert_eq!(slot.lock_by_txid(&bad.txid()).unwrap(), None);
        assert_eq!(slot.lock_by_txid(&control.txid()).unwrap(), Some(control));

        let UniValue::Arr(items) =
            call(&format!(r#"[["{}","{}"]]"#, good.txid(), bad.txid())).unwrap()
        else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 2);
        let UniValue::Obj(fields) = &items[0] else {
            panic!("expected object");
        };
        let got_txid = fields.iter().find(|(k, _)| k == "txid").unwrap().1.get_str().unwrap();
        assert_eq!(got_txid, good.txid().to_string());
        assert_eq!(items[1], UniValue::from("None"));

        // A failing store read maps through `instantsend::read_thrown` to `RPC_MISC_ERROR`.
        let injected = || StoreError::engine("test", ErrorKind::Io, "injected");
        let failing = Arc::new(InMemoryIsStore::default());
        failing.scripted.lock().unwrap().by_txid.push_back(Err(injected()));
        let failing_manager = Arc::new(IsManager::new(failing as _, gate, clock as _));
        slot.attach_instantsend(failing_manager);
        let read_err = call(&format!(r#"[["{}"]]"#, good.txid())).unwrap_err();
        let what = crate::instantsend::read_thrown(&injected()).what.into_owned();
        assert_eq!(read_err.to_object(), RpcError::new(RPC_MISC_ERROR, what).to_object());
        table.interrupt();
    }
}
