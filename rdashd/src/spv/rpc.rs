//! SPV mode's RPC handlers over the client and its event caches (SB18 S3).
//!
//! Every handler that touches the SPV runtime, store or wallet goes through [`RpcSlot::call`]
//! (`spv_call`), which bounds the wait, aborts the task on expiry and drops the client handle
//! before sending its answer so shutdown's `Arc::try_unwrap` succeeds.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use dash_clock::{Clock as _, SystemClock};
use dash_consensus::primitives::decode_block;
use dash_consensus::script::{
    DirectVerifier, InputCheck, ScriptFlags, ScriptPolicy, TxSigData, classify_failure,
};
use dash_consensus::tx::{COINBASE_MATURITY, check_transaction};
use dash_consensus::{BlsCtx, CoreSerialize as _, Tx, TxRef, format_money};
use dash_primitives::BlockHash;
use dash_rpc_spec::{Class, Gating, RpcCommand};
use dash_spv::{HeaderInfo, ProgressPercentage as _, SyncState};
use dashd_node::rpc::DEFAULT_SOCKET_EVENTS;
use dashd_node::warnings::Warnings;
use dashd_rpc::UniValue;
use dashd_rpc::blockchain::{
    BestChainLock, BlockReadError, HeaderFacts, TipInfo, best_chainlock_to_json, block_read_error,
    blockchain_info_to_json, format_getblock_result, format_getblockheader_result,
    parse_getblock_args, parse_getblockheader_args,
};
use dashd_rpc::core_write::TxJsonParams;
use dashd_rpc::dash::mnsync_status_to_json;
use dashd_rpc::mempool::{max_fee_exceeded_error, parse_sendrawtransaction_args};
use dashd_rpc::peers::{
    CORE_CLIENT_VERSION, ConnectionCounts, NetworkInfo, NetworkReach, network_info_to_json,
};
use dashd_rpc::protocol::{
    RPC_DESERIALIZATION_ERROR, RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER,
    RPC_TRANSACTION_ALREADY_IN_CHAIN, RPC_TRANSACTION_ERROR, RPC_TRANSACTION_REJECTED, RpcError,
};
use dashd_rpc::request::{get_int_i32, param};
use dashd_rpc::server::{Command, NodeControl, RpcServer};
use dashd_wallet_api::WalletLoader;

use super::chain::{Relay, SpvChain};
use super::events::SpvCache;
use super::owned::{InputCoin, OwnedInputScan, collect_owned_inputs};
use super::wallets::to_dashcore;
use super::{Shared, SpvClient};

pub(super) const CALL_BOUND: Duration = Duration::from_secs(10);
pub(super) const BROADCAST_BOUND: Duration = Duration::from_secs(30);
pub(super) const DRAIN_BOUND: Duration = Duration::from_secs(5);
const STALL_POLL: Duration = Duration::from_secs(1);
pub(super) const NOT_RESPONDING: &str = "SPV client not responding";
pub(super) const BROADCAST_TIMED_OUT: &str =
    "SPV broadcast timed out; the transaction may have been sent";

/// Core's `MASTERNODE_SYNC_BLOCKCHAIN` / `MASTERNODE_SYNC_FINISHED`.
const MASTERNODE_SYNC_BLOCKCHAIN: i32 = 1;
const MASTERNODE_SYNC_FINISHED: i32 = 999;

/// Hidden spec for `getspvinfo` (omitted from `help`'s overview).
static GETSPVINFO_SPEC: RpcCommand = RpcCommand {
    name: "getspvinfo",
    category: "hidden",
    whitelist_name: "getspvinfo",
    gating: Gating::Always,
    class: Class::Wont,
    args: &[],
    help: "getspvinfo\n\nReturns cached SPV client sync progress and peer count.\n",
};

/// Static client and chain parameters captured once at `SpvNode::start`.
#[derive(Clone)]
pub(super) struct SpvStaticInfo {
    pub(super) chain_name: String,
    pub(super) genesis_time: i64,
    pub(super) spv_dir: PathBuf,
    pub(super) tx_json: TxJsonParams,
    pub(super) subversion: String,
    pub(super) local_services: u64,
    pub(super) local_relay: bool,
    pub(super) filters_enabled: bool,
    /// Unless the wallet is disabled.
    pub(super) wallets: Option<(Arc<dyn WalletLoader>, Arc<SpvChain>)>,
}

type ClientTarget = (Arc<SpvClient>, tokio::runtime::Handle);

/// Counts the calls that hold a client clone, so that shutdown can wait for them.
#[derive(Default)]
struct InFlight {
    count: Mutex<usize>,
    idle: Condvar,
}

struct InFlightGuard(Arc<InFlight>);

impl InFlight {
    fn enter(self: &Arc<Self>) -> InFlightGuard {
        let mut n = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        InFlightGuard(Arc::clone(self))
    }

    fn wait_idle(&self, bound: Duration) {
        let deadline = Instant::now() + bound;
        let mut n = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        while *n > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (guard, res) =
                self.idle.wait_timeout(n, rem).unwrap_or_else(PoisonError::into_inner);
            n = guard;
            if res.timed_out() {
                break;
            }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut n = self.0.count.lock().unwrap_or_else(PoisonError::into_inner);
        *n -= 1;
        if *n == 0 {
            self.0.idle.notify_all();
        }
    }
}

/// Drops `call` (and its `Arc<C>` clone) before `_in_flight`, even if aborted before first poll.
struct TaskOwn<C, F> {
    call: Option<(F, Arc<C>)>,
    _in_flight: InFlightGuard,
}

/// Shared state between `SpvNode`, `RdashdEvents` and the registered RPC handlers.
pub(super) struct RpcSlot {
    target: Mutex<Option<ClientTarget>>,
    info: Mutex<Option<SpvStaticInfo>>,
    in_flight: Arc<InFlight>,
    shared: Arc<Shared>,
    cache: Arc<SpvCache>,
    warnings: Arc<Warnings>,
}

impl RpcSlot {
    pub(super) fn new(shared: Arc<Shared>, cache: Arc<SpvCache>, warnings: Arc<Warnings>) -> Self {
        Self {
            target: Mutex::new(None),
            info: Mutex::new(None),
            in_flight: Arc::new(InFlight::default()),
            shared,
            cache,
            warnings,
        }
    }

    pub(super) fn cache(&self) -> Arc<SpvCache> {
        Arc::clone(&self.cache)
    }

    pub(super) fn attach(
        &self,
        client: Arc<SpvClient>,
        runtime: tokio::runtime::Handle,
        info: SpvStaticInfo,
    ) {
        *self.info.lock().unwrap_or_else(PoisonError::into_inner) = Some(info);
        *self.target.lock().unwrap_or_else(PoisonError::into_inner) = Some((client, runtime));
    }

    pub(super) fn detach(&self) {
        self.target.lock().unwrap_or_else(PoisonError::into_inner).take();
        self.info.lock().unwrap_or_else(PoisonError::into_inner).take();
    }

    pub(super) fn wait_in_flight(&self, bound: Duration) {
        wait_in_flight(&self.in_flight, &self.shared.runtime_stalled, bound);
    }

    pub(super) fn is_running(&self) -> bool {
        self.target
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(client, _)| client.is_running())
    }

    pub(super) fn info(&self) -> Result<SpvStaticInfo, RpcError> {
        self.info.lock().unwrap_or_else(PoisonError::into_inner).clone().ok_or_else(not_responding)
    }

    pub(super) fn processed_cap_for(&self, filters_enabled: bool) -> Option<u32> {
        filters_enabled
            .then(|| self.cache.progress().filters().map(|f| f.committed_height()).unwrap_or(0))
    }

    pub(super) fn processed_cap_inputs(&self) -> Result<(Option<u32>, bool), RpcError> {
        let info = self.info()?;
        Ok((self.processed_cap_for(info.filters_enabled), info.wallets.is_some()))
    }

    /// Runs `f` on the client's runtime with `bound`. The only way an RPC handler reaches the
    /// client.
    pub(super) fn call<T, F, Fut>(&self, bound: Duration, f: F) -> Result<T, RpcError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<SpvClient>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
    {
        call_bounded(&self.target, &self.in_flight, &self.shared.runtime_stalled, bound, f)
    }

    /// Runs a broadcast on the client's runtime with `bound`, answering with
    /// [`BROADCAST_TIMED_OUT`] if the spawned call does not finish in time.
    pub(super) fn call_broadcast<T, F, Fut>(&self, bound: Duration, f: F) -> Result<T, RpcError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<SpvClient>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
    {
        call_bounded_with(
            &self.target,
            &self.in_flight,
            &self.shared.runtime_stalled,
            bound,
            BROADCAST_TIMED_OUT,
            f,
        )
    }
}

impl Relay for RpcSlot {
    /// Nobody waits for the peers here: the wallets may, under their locks, and the client may be
    /// waiting for the wallets.
    fn relay(&self, tx: &TxRef) {
        let tx = match to_dashcore(tx) {
            Ok(tx) => tx,
            Err(e) => {
                tracing::error!("a wallet's transaction {} was not sent: {e}", tx.txid());
                return;
            }
        };
        let target = self.target.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((client, runtime)) = target.as_ref() else {
            return;
        };
        let (client, in_flight) = (Arc::clone(client), self.in_flight.enter());
        runtime.spawn(async move {
            if let Err(e) = client.broadcast_transaction(&tx).await {
                tracing::warn!("a wallet's transaction was not sent: {e}");
            }
            drop(client);
            drop(in_flight);
        });
    }

    fn has_peers(&self) -> bool {
        self.cache.peer_count() > 0
    }
}

fn wait_in_flight(in_flight: &InFlight, stalled: &AtomicBool, bound: Duration) {
    if !stalled.load(Ordering::SeqCst) {
        in_flight.wait_idle(bound);
    }
}

fn not_responding() -> RpcError {
    RpcError::new(RPC_INTERNAL_ERROR, NOT_RESPONDING)
}

fn store_err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(RPC_INTERNAL_ERROR, e.to_string())
}

/// Core of `spv_call`, generic over the client type for unit testing without a full client.
fn call_bounded<C, T, F, Fut>(
    slot: &Mutex<Option<(Arc<C>, tokio::runtime::Handle)>>,
    in_flight: &Arc<InFlight>,
    stalled: &AtomicBool,
    bound: Duration,
    f: F,
) -> Result<T, RpcError>
where
    C: Send + Sync + 'static,
    T: Send + 'static,
    F: FnOnce(Arc<C>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
{
    call_bounded_with(slot, in_flight, stalled, bound, NOT_RESPONDING, f)
}

fn call_bounded_with<C, T, F, Fut>(
    slot: &Mutex<Option<(Arc<C>, tokio::runtime::Handle)>>,
    in_flight: &Arc<InFlight>,
    stalled: &AtomicBool,
    bound: Duration,
    on_timeout: &'static str,
    f: F,
) -> Result<T, RpcError>
where
    C: Send + Sync + 'static,
    T: Send + 'static,
    F: FnOnce(Arc<C>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
{
    if stalled.load(Ordering::SeqCst) {
        return Err(not_responding());
    }
    let (own, runtime) = {
        let guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let (client, runtime) = guard.as_ref().ok_or_else(not_responding)?;
        // Counted under the slot's lock: once shutdown has emptied the slot, its wait sees every call.
        let own = TaskOwn {
            call: Some((f, Arc::clone(client))),
            _in_flight: in_flight.enter(),
        };
        (own, runtime.clone())
    };
    let (tx, rx) = mpsc::sync_channel(1);
    let task = runtime.spawn(async move {
        let mut own = own;
        let answer = {
            let (f, client) = own.call.take().expect("called once");
            f(client).await
        };
        let _ = tx.send(answer);
        drop(own);
    });
    let deadline = Instant::now() + bound;
    loop {
        let now = Instant::now();
        if stalled.load(Ordering::SeqCst) || now >= deadline {
            task.abort();
            return Err(RpcError::new(RPC_INTERNAL_ERROR, on_timeout));
        }
        let step = (deadline - now).min(STALL_POLL);
        match rx.recv_timeout(step) {
            Ok(answer) => return answer,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(RpcError::new(RPC_INTERNAL_ERROR, on_timeout));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Registers SPV mode's chain and network commands on `table`.
pub(super) fn register(table: &Arc<RpcServer>, state: Arc<RpcSlot>) {
    let s = Arc::clone(&state);
    table.append_command(Command::new("getblockcount", move |_| getblockcount(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getbestblockhash", move |_| getbestblockhash(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getblockhash", move |r| getblockhash(&s, &r.params)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getblockheader", move |r| getblockheader(&s, &r.params)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getblockchaininfo", move |_| getblockchaininfo(&s)));
    let s = Arc::clone(&state);
    let control = Arc::clone(table.control());
    table.append_command(Command::new("getblock", move |r| getblock(&s, &*control, &r.params)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getbestchainlock", move |_| getbestchainlock(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getconnectioncount", move |_| getconnectioncount(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getnetworkinfo", move |_| getnetworkinfo(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("getpeerinfo", move |_| getpeerinfo(&s)));
    let s = Arc::clone(&state);
    table.append_command(Command::new("sendrawtransaction", move |r| {
        sendrawtransaction(&s, &r.params)
    }));
    let s = Arc::clone(&state);
    table.append_command(Command::new("mnsync", move |r| mnsync(&s, &r.params)));
    table.append_command(Command::with_spec(&GETSPVINFO_SPEC, move |_| getspvinfo(&state)));
}

fn header_facts(info: HeaderInfo, n_tx: u32) -> HeaderFacts {
    HeaderFacts {
        hash: info.hash,
        header: info.header,
        height: info.height,
        confirmations: info.confirmations,
        median_time_past: info.median_time_past,
        chain_work: info.chain_work,
        n_tx,
        next: info.next,
        chainlock: info.chainlock,
    }
}

/// Maximum retries when a reorg invalidates a verified wallet locator anchor mid-RPC.
const CAP_RETRIES: usize = 4;

/// Snapshot of the loaded wallets' scanned height and checkpoint locators, taken under one
/// read guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletSyncSnapshot {
    pub synced_height: u32,
    /// Each wallet's birth height and locator.
    pub locators: Vec<(u32, Vec<dashcore::BlockHash>)>,
}

/// Resolves the highest active height `<= cached` that every loaded wallet has scanned on the
/// current active chain, returning the cap and the `(height, hash)` anchors proved active.
///
/// Checking each wallet's `synced_locator()` against the store's active chain closes both the
/// post-reorg window before `FilterSyncManager::rewind` lowers `synced_height()` and the window
/// after `rewind` before the next progress event updates `SpvCache`. A wallet without a locator
/// has committed nothing that can be placed on a branch: only the heights below its birth, which
/// it never scans, are safe to name.
async fn resolve_cap_with<F, Fut>(
    cached: u32,
    wallet: Option<&WalletSyncSnapshot>,
    mut active_height: F,
) -> Result<(u32, Vec<(u32, dashcore::BlockHash)>), RpcError>
where
    F: FnMut(dashcore::BlockHash) -> Fut,
    Fut: Future<Output = Result<Option<u32>, RpcError>>,
{
    let Some(wallet) = wallet else {
        return Ok((cached, Vec::new()));
    };
    let mut cap = cached.min(wallet.synced_height);
    let mut anchors = Vec::with_capacity(wallet.locators.len());
    for (birth, locator) in &wallet.locators {
        if locator.is_empty() {
            cap = cap.min(birth.saturating_sub(1));
            continue;
        }
        let mut found = None;
        for &hash in locator {
            if let Some(height) = active_height(hash).await? {
                found = Some((height, hash));
                break;
            }
        }
        match found {
            Some((height, hash)) => {
                cap = cap.min(height);
                anchors.push((height, hash));
            }
            None => return Ok((0, Vec::new())),
        }
    }
    Ok((cap, anchors))
}

/// Runs `op(Some(cap))` with `cap` resolved from `cached`, `wallet_snap`, and `active_height`,
/// re-verifying every active anchor after `op` so a reorg landing between resolution and `op`
/// triggers a retry rather than exposing an unscanned block on the new branch.
async fn run_with_cap_recheck<T, WF, WFut, AF, AFut, OF, OFut>(
    cached: u32,
    mut read_wallet: WF,
    mut active_height: AF,
    mut op: OF,
) -> Result<T, RpcError>
where
    WF: FnMut() -> WFut,
    WFut: Future<Output = Option<WalletSyncSnapshot>>,
    AF: FnMut(dashcore::BlockHash) -> AFut,
    AFut: Future<Output = Result<Option<u32>, RpcError>>,
    OF: FnMut(Option<u32>) -> OFut,
    OFut: Future<Output = Result<T, RpcError>>,
{
    for _ in 0..=CAP_RETRIES {
        let snap = read_wallet().await;
        let (cap, anchors) = resolve_cap_with(cached, snap.as_ref(), &mut active_height).await?;
        let out = op(Some(cap)).await?;
        let mut still_active = true;
        for &(height, hash) in &anchors {
            if active_height(hash).await? != Some(height) {
                still_active = false;
                break;
            }
        }
        if still_active {
            return Ok(out);
        }
    }
    op(Some(0)).await
}

async fn with_processed_cap<T, F, Fut>(
    client: &SpvClient,
    cache_cap: Option<u32>,
    has_wallet: bool,
    mut op: F,
) -> Result<T, RpcError>
where
    F: FnMut(Option<u32>) -> Fut,
    Fut: Future<Output = Result<T, RpcError>>,
{
    let Some(cached) = cache_cap else {
        return op(None).await;
    };
    if !has_wallet {
        return op(Some(cached)).await;
    }
    run_with_cap_recheck(
        cached,
        || async { client.wallet().read().await.place() },
        |hash| async move { client.header_height(&hash).await.map_err(store_err) },
        op,
    )
    .await
}

fn getblockcount(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let (cap, has_wallet) = state.processed_cap_inputs()?;
    let tip = state
        .call(CALL_BOUND, move |c| async move {
            with_processed_cap(&c, cap, has_wallet, |cap| {
                let c = Arc::clone(&c);
                async move { c.processed_tip(cap).await.map_err(store_err) }
            })
            .await
        })?
        .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "No blocks in chain"))?;
    Ok(i64::from(tip.height).into())
}

fn getbestblockhash(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let (cap, has_wallet) = state.processed_cap_inputs()?;
    let tip = state
        .call(CALL_BOUND, move |c| async move {
            with_processed_cap(&c, cap, has_wallet, |cap| {
                let c = Arc::clone(&c);
                async move { c.processed_tip(cap).await.map_err(store_err) }
            })
            .await
        })?
        .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "No blocks in chain"))?;
    Ok(tip.hash.to_string().into())
}

fn getblockhash(state: &RpcSlot, params: &UniValue) -> Result<UniValue, RpcError> {
    let height = get_int_i32(param(params, 0))?;
    if height < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"));
    }
    let (cap, has_wallet) = state.processed_cap_inputs()?;
    let h = height as u32;
    let hash = state
        .call(CALL_BOUND, move |c| async move {
            with_processed_cap(&c, cap, has_wallet, |cap| {
                let c = Arc::clone(&c);
                async move { c.active_hash_up_to(h, cap).await.map_err(store_err) }
            })
            .await
        })?
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
    Ok(hash.to_string().into())
}

fn getblockheader(state: &RpcSlot, params: &UniValue) -> Result<UniValue, RpcError> {
    let (hash, verbose) = parse_getblockheader_args(params)?;
    let (cap, has_wallet) = state.processed_cap_inputs()?;
    let (info, n_tx) = state.call(CALL_BOUND, move |c| async move {
        let info = with_processed_cap(&c, cap, has_wallet, |cap| {
            let c = Arc::clone(&c);
            async move { c.header_info(hash, cap).await.map_err(store_err) }
        })
        .await?
        .ok_or_else(|| block_read_error(BlockReadError::NotFound))?;
        let n_tx = if verbose {
            c.stored_block_at(info.height)
                .await
                .map_err(store_err)?
                .filter(|b| b.hash().as_byte_array() == hash.as_bytes())
                .map_or(0, |b| b.block().txdata.len() as u32)
        } else {
            0
        };
        Ok((info, n_tx))
    })?;
    Ok(format_getblockheader_result(&header_facts(info, n_tx), verbose))
}

fn getblockchaininfo(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let info = state.info()?;
    let cap = state.processed_cap_for(info.filters_enabled);
    let has_wallet = info.wallets.is_some();
    let synced = state.cache.progress().is_synced();
    let tip = state
        .call(CALL_BOUND, move |c| async move {
            with_processed_cap(&c, cap, has_wallet, |cap| {
                let c = Arc::clone(&c);
                async move { c.processed_tip(cap).await.map_err(store_err) }
            })
            .await
        })?
        .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "No blocks in chain"))?;
    let now = SystemClock.node_now().secs();
    let verification_progress =
        verification_progress_from_time(info.genesis_time, i64::from(tip.header.time()), now);
    let tip_info = TipInfo {
        height: tip.height,
        hash: tip.hash,
        bits: tip.header.bits(),
        time: tip.header.time(),
        median_time_past: tip.median_time_past,
        headers: tip.header_tip,
        verification_progress,
        initial_block_download: !synced,
        chain_work: tip.chain_work,
        prune: None,
    };
    let size_on_disk = dir_size(&info.spv_dir);
    let warnings = state.warnings.get_warnings(false);
    Ok(blockchain_info_to_json(&info.chain_name, &tip_info, size_on_disk, None, &warnings))
}

fn getblock(
    state: &RpcSlot,
    control: &dyn NodeControl,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let (hash, verbosity) = parse_getblock_args(params)?;
    let info = state.info()?;
    let cap = state.processed_cap_for(info.filters_enabled);
    let has_wallet = info.wallets.is_some();
    let (hdr, hashed_block) = state.call(CALL_BOUND, move |c| async move {
        let hdr = with_processed_cap(&c, cap, has_wallet, |cap| {
            let c = Arc::clone(&c);
            async move { c.header_info(hash, cap).await.map_err(store_err) }
        })
        .await?
        .ok_or_else(|| block_read_error(BlockReadError::NotFound))?;
        let block = c
            .stored_block_at(hdr.height)
            .await
            .map_err(store_err)?
            .filter(|b| b.hash().as_byte_array() == hash.as_bytes())
            .ok_or_else(|| block_read_error(BlockReadError::NotOnDisk))?;
        Ok((hdr, block))
    })?;
    let raw = dashcore::consensus::serialize(hashed_block.block());
    let mut cursor = raw.as_slice();
    let block = decode_block(&mut cursor)
        .map_err(|e| RpcError::new(RPC_INTERNAL_ERROR, format!("Stored block decode failed: {e}")))?
        .into_value();
    let facts = header_facts(hdr, block.txs().len() as u32);
    format_getblock_result(
        control,
        None,
        &facts,
        &block,
        verbosity,
        None,
        &info.tx_json,
        BlsCtx::BASIC,
    )
}

fn getbestchainlock(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let best = state.call(CALL_BOUND, move |c| async move {
        let Some(cl) = c.best_verified_chainlock().await else {
            return Ok(None);
        };
        let block_hash = BlockHash::from(*cl.block_hash.as_byte_array());
        let known_block = c.header_info(block_hash, None).await.map_err(store_err)?.is_some();
        Ok(Some(BestChainLock {
            height: cl.block_height as i32,
            block_hash,
            sig: cl.signature.to_bytes(),
            known_block,
        }))
    })?;
    best_chainlock_to_json(best)
}

fn getconnectioncount(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let _ = state.info()?;
    Ok((state.cache.peer_count() as u64).into())
}

fn getpeerinfo(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let _ = state.info()?;
    let mut arr = UniValue::new_array();
    for peer in state.cache.peers() {
        let mut obj = UniValue::new_object();
        obj.push_kv_end("id", peer.id.into());
        obj.push_kv_end("addr", peer.addr.to_string().into());
        obj.push_kv_end("inbound", false.into());
        obj.push_kv_end("conntime", peer.conntime.into());
        arr.push_back(obj);
    }
    Ok(arr)
}

fn sendrawtransaction(state: &RpcSlot, params: &UniValue) -> Result<UniValue, RpcError> {
    let args = parse_sendrawtransaction_args(params)?;
    check_transaction(&args.tx)
        .map_err(|e| RpcError::new(RPC_TRANSACTION_REJECTED, e.to_string()))?;
    let txid = args.tx.txid();
    let raw = args.tx.core_serialize();
    let dashcore_tx: dashcore::Transaction =
        dashcore::consensus::deserialize(&raw).map_err(|_| {
            RpcError::new(
                RPC_DESERIALIZATION_ERROR,
                "TX decode failed. Make sure the tx has at least one input.",
            )
        })?;
    if let Some((loader, chain)) = state.info()?.wallets {
        let scan = collect_owned_inputs(&*loader, &*chain, &args.tx)
            .map_err(|e| RpcError::new(RPC_INTERNAL_ERROR, e.to_string()))?;
        check_owned_inputs(&args.tx, &scan, args.max_tx_fee)?;
    }
    state.call_broadcast(BROADCAST_BOUND, move |c| async move {
        c.broadcast_transaction(&dashcore_tx)
            .await
            .map_err(|e| RpcError::new(RPC_TRANSACTION_ERROR, e.to_string()))
    })?;
    Ok(txid.to_string().into())
}

/// Checks InstantSend conflicts, mempool conflicts, block-spent inputs, immature coinbase coins,
/// value-in vs value-out, unspent input scripts, and `max_tx_fee` in Core's order. An unconfirmed resend passes; a
/// confirmed resend answers `-27`.
fn check_owned_inputs(tx: &Tx, scan: &OwnedInputScan, max_tx_fee: i64) -> Result<(), RpcError> {
    if scan.known_txid {
        if scan.known_in_block {
            return Err(RpcError::new(
                RPC_TRANSACTION_ALREADY_IN_CHAIN,
                "Transaction already in block chain",
            ));
        }
        return Ok(());
    }
    if scan.inputs.iter().any(|slot| matches!(slot, Some(InputCoin::SpentByInstantSend))) {
        return Err(RpcError::new(RPC_TRANSACTION_REJECTED, "tx-txlock-conflict"));
    }
    let has_scripts = scan
        .inputs
        .iter()
        .any(|slot| matches!(slot, Some(InputCoin::Unspent(_) | InputCoin::SpentInMempool(_))));
    let txdata = has_scripts.then(|| TxSigData::new(tx.raw()));
    if let Some(txdata) = &txdata {
        for (n_in, slot) in scan.inputs.iter().enumerate() {
            let Some(InputCoin::SpentInMempool(coin)) = slot else {
                continue;
            };
            let check = InputCheck::new(txdata, n_in, &coin.script_pubkey, ScriptFlags::STANDARD)
                .expect("STANDARD flags are valid");
            if check.run(&DirectVerifier).is_err() {
                return Err(RpcError::new(RPC_TRANSACTION_REJECTED, "txn-mempool-conflict"));
            }
        }
    }
    if scan.inputs.iter().any(|slot| matches!(slot, Some(InputCoin::SpentInBlock))) {
        return Err(RpcError::new(RPC_TRANSACTION_ERROR, "bad-txns-inputs-missingorspent"));
    }
    for slot in &scan.inputs {
        if let Some(InputCoin::Unspent(coin)) = slot
            && let Some(depth) = coin.coinbase_depth
            && depth < COINBASE_MATURITY
        {
            return Err(RpcError::new(
                RPC_TRANSACTION_REJECTED,
                format!(
                    "bad-txns-premature-spend-of-coinbase, tried to spend coinbase at depth {depth}"
                ),
            ));
        }
    }
    let unspent_in = unspent_value_in(&scan.inputs);
    if let Some(value_in) = unspent_in {
        let value_out = tx.value_out();
        if value_in < value_out {
            return Err(RpcError::new(
                RPC_TRANSACTION_REJECTED,
                format!(
                    "bad-txns-in-belowout, value in ({}) < value out ({})",
                    format_money(value_in),
                    format_money(value_out),
                ),
            ));
        }
    }
    if let Some(txdata) = &txdata {
        verify_unspent_inputs(txdata, &scan.inputs)?;
    }
    if max_tx_fee > 0
        && let Some(value_in) = unspent_in
        && value_in - tx.value_out() > max_tx_fee
    {
        return Err(max_fee_exceeded_error());
    }
    Ok(())
}

/// Verifies every unspent wallet-owned input under `STANDARD` flags.
fn verify_unspent_inputs(
    txdata: &TxSigData<'_>,
    inputs: &[Option<InputCoin>],
) -> Result<(), RpcError> {
    for (n_in, slot) in inputs.iter().enumerate() {
        let Some(InputCoin::Unspent(coin)) = slot else {
            continue;
        };
        let check = InputCheck::new(txdata, n_in, &coin.script_pubkey, ScriptFlags::STANDARD)
            .expect("STANDARD flags are valid");
        if let Err(first) = check.run(&DirectVerifier) {
            let failure = classify_failure(&check, first, ScriptPolicy::V24_0, &DirectVerifier);
            return Err(RpcError::new(RPC_TRANSACTION_REJECTED, failure.reject_reason()));
        }
    }
    Ok(())
}

/// Total input value in duffs when every input is an unspent wallet coin; `None` otherwise.
fn unspent_value_in(inputs: &[Option<InputCoin>]) -> Option<i64> {
    if inputs.is_empty() {
        return None;
    }
    let mut total = 0i64;
    for slot in inputs {
        let InputCoin::Unspent(coin) = slot.as_ref()? else {
            return None;
        };
        total = total.checked_add(coin.value)?;
    }
    Some(total)
}

fn getnetworkinfo(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let info = state.info()?;
    let peers = state.cache.peer_count() as u64;
    let net_info = NetworkInfo {
        version: CORE_CLIENT_VERSION,
        build_version: dashd_node::FULL_VERSION.to_owned(),
        subversion: info.subversion,
        protocol_version: dashd_p2p::fingerprint::PROTOCOL_VERSION.get(),
        local_services: info.local_services,
        local_relay: info.local_relay,
        time_offset: None,
        network_active: true,
        connections: ConnectionCounts {
            inbound: 0,
            outbound: peers,
        },
        connections_mn: ConnectionCounts::default(),
        socket_events: DEFAULT_SOCKET_EVENTS,
        networks: vec![
            NetworkReach {
                name: "ipv4",
                reachable: true,
                proxy: None,
            },
            NetworkReach {
                name: "ipv6",
                reachable: true,
                proxy: None,
            },
            NetworkReach {
                name: "onion",
                reachable: false,
                proxy: None,
            },
            NetworkReach {
                name: "i2p",
                reachable: false,
                proxy: None,
            },
            NetworkReach {
                name: "cjdns",
                reachable: false,
                proxy: None,
            },
        ],
        relay_fees: None,
        local_addresses: Vec::new(),
    };
    Ok(network_info_to_json(&net_info, &*state.warnings))
}

fn mnsync(state: &RpcSlot, params: &UniValue) -> Result<UniValue, RpcError> {
    let mode = param(params, 0).get_str()?;
    if mode != "status" {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("mnsync '{mode}' is not supported in SPV mode"),
        ));
    }
    let _ = state.info()?;
    let snap = state.cache.progress_snapshot();
    let is_synced = snap.progress.is_synced();
    let (asset_id, asset_name) = if is_synced {
        (MASTERNODE_SYNC_FINISHED, "MASTERNODE_SYNC_FINISHED")
    } else {
        (MASTERNODE_SYNC_BLOCKCHAIN, "MASTERNODE_SYNC_BLOCKCHAIN")
    };
    Ok(mnsync_status_to_json(asset_id, asset_name, snap.asset_start_time, 0, is_synced, is_synced))
}

fn sync_state_name(state: Option<SyncState>) -> &'static str {
    match state {
        Some(SyncState::WaitForEvents) => "WaitForEvents",
        Some(SyncState::WaitingForConnections) => "WaitingForConnections",
        Some(SyncState::Syncing) => "Syncing",
        Some(SyncState::Synced) => "Synced",
        Some(SyncState::Error) => "Error",
        None => "Disabled",
    }
}

fn getspvinfo(state: &RpcSlot) -> Result<UniValue, RpcError> {
    let info = state.info()?;
    let progress = state.cache.progress();
    let peers = state.cache.peer_count() as u64;
    let running = state.is_running();
    let wallet_synced_height = match info.wallets {
        Some(_) => state.call(CALL_BOUND, |c| async move {
            Ok(c.wallet().read().await.place().map(|place| place.synced_height))
        })?,
        None => None,
    };
    let committed = progress.filters().map_or(0, |f| f.committed_height());
    // The filters hear only at their next tick that a wallet has asked for a scan.
    let is_synced =
        progress.is_synced() && wallet_synced_height.is_none_or(|height| height >= committed);
    let mut o = UniValue::new_object();
    o.push_kv_end(
        "headers",
        u64::from(progress.headers().map(|h| h.current_height()).unwrap_or(0)).into(),
    );
    o.push_kv_end(
        "filter_headers",
        u64::from(progress.filter_headers().map(|fh| fh.current_height()).unwrap_or(0)).into(),
    );
    o.push_kv_end("filters_committed", u64::from(committed).into());
    o.push_kv_end(
        "masternodes",
        sync_state_name(progress.masternodes().ok().map(|m| m.state())).into(),
    );
    o.push_kv_end(
        "chainlock_height",
        u64::from(progress.chainlocks().map(|c| c.best_validated_height()).unwrap_or(0)).into(),
    );
    o.push_kv_end("wallet_synced_height", u64::from(wallet_synced_height.unwrap_or(0)).into());
    o.push_kv_end("synced", is_synced.into());
    o.push_kv_end("mempool", sync_state_name(progress.mempool().ok().map(|m| m.state())).into());
    o.push_kv_end("peers", peers.into());
    o.push_kv_end("running", running.into());
    Ok(o)
}

/// Estimates verification progress in `[0.0, 1.0]` from the processed tip header timestamp.
fn verification_progress_from_time(genesis_time: i64, header_time: i64, now: i64) -> f64 {
    if now <= genesis_time || header_time >= now {
        return 1.0;
    }
    if header_time <= genesis_time {
        return 0.0;
    }
    ((header_time - genesis_time) as f64 / (now - genesis_time) as f64).clamp(0.0, 1.0)
}

/// Total size in bytes of files under `dir`.
fn dir_size(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total = total.saturating_add(dir_size(&entry.path()));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::super::owned::OwnedCoin;
    use super::*;

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
    }

    #[test]
    fn a_call_is_counted_before_the_slot_can_be_emptied() {
        let rt = test_runtime();
        let client = Arc::new(42u32);
        let slot = Mutex::new(Some((Arc::clone(&client), rt.handle().clone())));
        let in_flight = Arc::new(InFlight::default());
        let stalled = AtomicBool::new(false);
        std::thread::scope(|s| {
            // Parks the call where it is counted.
            let held = in_flight.count.lock().unwrap();
            let call = s.spawn(|| {
                call_bounded(&slot, &in_flight, &stalled, Duration::from_secs(5), |c| async move {
                    Ok::<_, RpcError>(*c)
                })
            });
            let limit = Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&client) < 3 {
                assert!(Instant::now() < limit, "the call never took the client");
                std::thread::yield_now();
            }
            let until = Instant::now() + Duration::from_millis(200);
            while Instant::now() < until {
                assert!(
                    slot.try_lock().is_err(),
                    "the slot can be emptied under an uncounted call"
                );
                std::thread::yield_now();
            }
            drop(held);
            assert_eq!(call.join().unwrap().unwrap(), 42);
        });
        slot.lock().unwrap().take();
        wait_in_flight(&in_flight, &stalled, DRAIN_BOUND);
        assert_eq!(Arc::strong_count(&client), 1);
    }

    #[test]
    fn spv_call_stalled_empty_ok_and_timeout_restore_handle_count() {
        let rt = test_runtime();
        let handle = Arc::new(42u32);
        let slot = Mutex::new(None);
        let in_flight = Arc::new(InFlight::default());
        let stalled = AtomicBool::new(false);

        // Empty slot fails immediately.
        let err = call_bounded(
            &slot,
            &in_flight,
            &stalled,
            Duration::from_secs(1),
            |_: Arc<u32>| async { Ok::<_, RpcError>(1) },
        )
        .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(format!("{err:?}").contains(NOT_RESPONDING));

        // Attach handle (count becomes 2: local + slot).
        *slot.lock().unwrap() = Some((Arc::clone(&handle), rt.handle().clone()));
        assert_eq!(Arc::strong_count(&handle), 2);

        // Normal completion drops the task's clone before returning.
        let val = call_bounded(
            &slot,
            &in_flight,
            &stalled,
            Duration::from_secs(1),
            |c| async move { Ok(*c) },
        )
        .unwrap();
        assert_eq!(val, 42);
        assert_eq!(Arc::strong_count(&handle), 2);

        // Timeout aborts the task and drops its clone so handle count returns to slot + local.
        let started = Instant::now();
        let err =
            call_bounded(&slot, &in_flight, &stalled, Duration::from_millis(60), |c| async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, RpcError>(*c)
            })
            .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(format!("{err:?}").contains(NOT_RESPONDING));
        assert!(started.elapsed() < Duration::from_secs(10));
        wait_in_flight(&in_flight, &stalled, Duration::from_millis(500));
        assert_eq!(Arc::strong_count(&handle), 2, "aborted task must release its client clone");

        // Stalled flag fails immediately without cloning the handle.
        stalled.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let err =
            call_bounded(&slot, &in_flight, &stalled, Duration::from_secs(10), |c| async move {
                Ok::<_, RpcError>(*c)
            })
            .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(Arc::strong_count(&handle), 2);

        // Detaching the slot leaves strong_count == 1 (as shutdown's Arc::try_unwrap requires).
        slot.lock().unwrap().take();
        assert_eq!(Arc::strong_count(&handle), 1);
    }

    #[test]
    fn broadcast_timeout_reports_may_have_been_sent() {
        let rt = test_runtime();
        let handle = Arc::new(42u32);
        let slot = Mutex::new(Some((Arc::clone(&handle), rt.handle().clone())));
        let in_flight = Arc::new(InFlight::default());
        let stalled = AtomicBool::new(false);

        let err = call_bounded_with(
            &slot,
            &in_flight,
            &stalled,
            Duration::from_millis(60),
            BROADCAST_TIMED_OUT,
            |c| async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, RpcError>(*c)
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(format!("{err:?}").contains(BROADCAST_TIMED_OUT), "{err:?}");

        // Already stalled before spawning: broadcast never started, so answer NOT_RESPONDING.
        stalled.store(true, Ordering::SeqCst);
        let err = call_bounded_with(
            &slot,
            &in_flight,
            &stalled,
            Duration::from_secs(10),
            BROADCAST_TIMED_OUT,
            |c| async move { Ok::<_, RpcError>(*c) },
        )
        .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(format!("{err:?}").contains(NOT_RESPONDING), "{err:?}");
    }

    #[test]
    fn shutdown_wait_drains_non_yielding_timed_out_call() {
        let rt = test_runtime();
        let handle = Arc::new(42u32);
        let slot = Mutex::new(Some((Arc::clone(&handle), rt.handle().clone())));
        let in_flight = Arc::new(InFlight::default());
        let stalled = AtomicBool::new(false);

        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (unblock_tx, unblock_rx) = mpsc::sync_channel(1);
        let err = call_bounded(
            &slot,
            &in_flight,
            &stalled,
            Duration::from_secs(2),
            move |c| async move {
                let _ = started_tx.send(());
                let _ = unblock_rx.recv();
                Ok::<_, RpcError>(*c)
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), RPC_INTERNAL_ERROR);
        assert!(format!("{err:?}").contains(NOT_RESPONDING));
        started_rx.recv_timeout(Duration::from_secs(5)).expect("task started");

        slot.lock().unwrap().take();
        assert_eq!(Arc::strong_count(&handle), 2, "blocked task still holds its client clone");

        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = unblock_tx.send(());
        });
        wait_in_flight(&in_flight, &stalled, DRAIN_BOUND);
        assert_eq!(Arc::strong_count(&handle), 1, "shutdown wait must drain in-flight call");
        releaser.join().unwrap();
    }

    #[test]
    fn verification_progress_bounds() {
        assert_eq!(verification_progress_from_time(100, 100, 200), 0.0);
        assert_eq!(verification_progress_from_time(100, 150, 200), 0.5);
        assert_eq!(verification_progress_from_time(100, 200, 200), 1.0);
        assert_eq!(verification_progress_from_time(100, 250, 200), 1.0);
        assert_eq!(verification_progress_from_time(200, 100, 150), 1.0);
    }

    #[test]
    fn verify_owned_inputs_skips_foreign_unsigned_and_checks_own() {
        use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
        use dash_consensus::script::SIGHASH_ALL;
        use dash_signing::key_io::{Destination, Key, SecretBytes, hash160};
        use dash_signing::secret::SecretMemory;
        use dash_signing::sign::{
            Creator, FillableSigningProvider, SignatureData, produce_signature, update_input,
        };

        let key = Key {
            secret: SecretBytes::new(&[7u8; 32], &SecretMemory::HEAP).unwrap(),
            compressed: true,
        };
        let spk = Destination::PkHash(hash160(&key.pubkey())).script();
        let mut raw_tx = Transaction::new(
            2,
            TxType::Spend,
            vec![
                TxIn::new(OutPoint::new(TxHash::from([1u8; 32]), 0), Default::default(), u32::MAX),
                TxIn::new(OutPoint::new(TxHash::from([2u8; 32]), 0), Default::default(), u32::MAX),
            ],
            vec![TxOut::from_duffs(50_000, spk.clone().into())],
            0,
            Vec::new(),
        );
        let owned_scan = OwnedInputScan {
            known_txid: false,
            known_in_block: false,
            inputs: vec![
                None,
                Some(InputCoin::Unspent(OwnedCoin {
                    value: 100_000,
                    script_pubkey: spk.clone(),
                    coinbase_depth: None,
                })),
            ],
        };

        let err = check_owned_inputs(&Tx::new(raw_tx.clone()), &owned_scan, 0).unwrap_err();
        assert_eq!(err.code(), RPC_TRANSACTION_REJECTED);
        assert!(
            format!("{err:?}").contains(
                "mandatory-script-verify-flag-failed (Operation not valid with the current stack size)"
            ),
            "{err:?}"
        );

        let mut provider = FillableSigningProvider::default();
        provider.add_key(key);
        let mut sigdata = SignatureData::default();
        let creator = Creator {
            tx: &raw_tx,
            n_in: 1,
            hash_type: SIGHASH_ALL,
        };
        assert!(produce_signature(&provider, &creator, &spk, &mut sigdata));
        update_input(&mut raw_tx, 1, &sigdata);

        // Input 0 stays foreign and unsigned; input 1 is signed and valid.
        check_owned_inputs(&Tx::new(raw_tx.clone()), &owned_scan, 0).unwrap();

        // SpentInMempool: validly signed replacement passes, invalid sig answers txn-mempool-conflict.
        let mempool_scan = OwnedInputScan {
            known_txid: false,
            known_in_block: false,
            inputs: vec![
                None,
                Some(InputCoin::SpentInMempool(OwnedCoin {
                    value: 100_000,
                    script_pubkey: spk.clone(),
                    coinbase_depth: None,
                })),
            ],
        };
        check_owned_inputs(&Tx::new(raw_tx.clone()), &mempool_scan, 10_000).unwrap();

        // Mutating a byte inside R in input 1's DER signature fails with Core's NULLFAIL reason
        // for an unspent coin, and txn-mempool-conflict for a mempool-spent coin.
        let mut inputs = raw_tx.inputs().to_vec();
        let mut sig = inputs[1].script_sig().as_bytes().to_vec();
        let r_len = usize::from(sig[4]);
        sig[5 + r_len - 1] ^= 0x01;
        inputs[1] = TxIn::new(inputs[1].prevout(), sig.into(), inputs[1].sequence());
        let bad_tx = Transaction::new(
            raw_tx.version(),
            raw_tx.tx_type(),
            inputs,
            raw_tx.outputs().to_vec(),
            raw_tx.lock_time(),
            raw_tx.extra_payload().to_vec(),
        );
        let err = check_owned_inputs(&Tx::new(bad_tx.clone()), &owned_scan, 0).unwrap_err();
        assert_eq!(err.code(), RPC_TRANSACTION_REJECTED);
        assert!(
            format!("{err:?}").contains(
                "mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)"
            ),
            "{err:?}"
        );
        assert_eq!(
            check_owned_inputs(&Tx::new(bad_tx.clone()), &mempool_scan, 10_000).unwrap_err(),
            RpcError::new(RPC_TRANSACTION_REJECTED, "txn-mempool-conflict")
        );

        // SpentInBlock answers -25; unconfirmed resend passes; confirmed resend answers -27.
        let block_scan = OwnedInputScan {
            known_txid: false,
            known_in_block: false,
            inputs: vec![None, Some(InputCoin::SpentInBlock)],
        };
        assert_eq!(
            check_owned_inputs(&Tx::new(bad_tx.clone()), &block_scan, 10_000).unwrap_err(),
            RpcError::new(RPC_TRANSACTION_ERROR, "bad-txns-inputs-missingorspent")
        );
        let resend_scan = OwnedInputScan {
            known_txid: true,
            known_in_block: false,
            ..block_scan.clone()
        };
        check_owned_inputs(&Tx::new(bad_tx.clone()), &resend_scan, 10_000).unwrap();
        let confirmed_resend_scan = OwnedInputScan {
            known_txid: true,
            known_in_block: true,
            ..block_scan
        };
        assert_eq!(
            check_owned_inputs(&Tx::new(bad_tx), &confirmed_resend_scan, 10_000).unwrap_err(),
            RpcError::new(RPC_TRANSACTION_ALREADY_IN_CHAIN, "Transaction already in block chain")
        );

        // Outputs above unspent inputs answer bad-txns-in-belowout before script checks.
        let over_tx = Transaction::new(
            2,
            TxType::Spend,
            vec![TxIn::new(
                OutPoint::new(TxHash::from([3u8; 32]), 0),
                Default::default(),
                u32::MAX,
            )],
            vec![TxOut::from_duffs(200_000_000, spk.clone().into())],
            0,
            Vec::new(),
        );
        let over_scan = OwnedInputScan {
            known_txid: false,
            known_in_block: false,
            inputs: vec![Some(InputCoin::Unspent(OwnedCoin {
                value: 100_000_000,
                script_pubkey: spk,
                coinbase_depth: None,
            }))],
        };
        assert_eq!(
            check_owned_inputs(&Tx::new(over_tx), &over_scan, 10_000).unwrap_err(),
            RpcError::new(
                RPC_TRANSACTION_REJECTED,
                "bad-txns-in-belowout, value in (1.00) < value out (2.00)"
            )
        );
    }

    #[test]
    fn check_owned_inputs_follows_core_order_across_mixed_pairs() {
        use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
        use dash_consensus::script::SIGHASH_ALL;
        use dash_signing::key_io::{Destination, Key, SecretBytes, hash160};
        use dash_signing::secret::SecretMemory;
        use dash_signing::sign::{
            Creator, FillableSigningProvider, SignatureData, produce_signature, update_input,
        };

        let key = Key {
            secret: SecretBytes::new(&[9u8; 32], &SecretMemory::HEAP).unwrap(),
            compressed: true,
        };
        let spk = Destination::PkHash(hash160(&key.pubkey())).script();
        let coin = |value| OwnedCoin {
            value,
            script_pubkey: spk.clone(),
            coinbase_depth: None,
        };
        let make_tx = |out_val: i64| {
            Transaction::new(
                2,
                TxType::Spend,
                vec![
                    TxIn::new(
                        OutPoint::new(TxHash::from([1u8; 32]), 0),
                        Default::default(),
                        u32::MAX,
                    ),
                    TxIn::new(
                        OutPoint::new(TxHash::from([2u8; 32]), 0),
                        Default::default(),
                        u32::MAX,
                    ),
                ],
                vec![TxOut::from_duffs(out_val, spk.clone().into())],
                0,
                Vec::new(),
            )
        };
        let scan = |a: InputCoin, b: InputCoin| OwnedInputScan {
            known_txid: false,
            known_in_block: false,
            inputs: vec![Some(a), Some(b)],
        };

        let unsigned_tx = Tx::new(make_tx(50_000));
        let mut signed_in0 = make_tx(50_000);
        let mut provider = FillableSigningProvider::default();
        provider.add_key(key);
        let mut sigdata = SignatureData::default();
        let creator = Creator {
            tx: &signed_in0,
            n_in: 0,
            hash_type: SIGHASH_ALL,
        };
        assert!(produce_signature(&provider, &creator, &spk, &mut sigdata));
        update_input(&mut signed_in0, 0, &sigdata);
        let signed_in0_tx = Tx::new(signed_in0);

        // 1. InstantSend conflict beats mempool conflict (even when IS is at index 1).
        assert_eq!(
            check_owned_inputs(
                &unsigned_tx,
                &scan(InputCoin::SpentInMempool(coin(100_000)), InputCoin::SpentByInstantSend),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_REJECTED, "tx-txlock-conflict")
        );
        assert_eq!(
            check_owned_inputs(
                &signed_in0_tx,
                &scan(InputCoin::SpentByInstantSend, InputCoin::Unspent(coin(100_000))),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_REJECTED, "tx-txlock-conflict")
        );

        // 2. Mempool conflict (bad script) beats SpentInBlock even when SpentInBlock is at index 0.
        assert_eq!(
            check_owned_inputs(
                &unsigned_tx,
                &scan(InputCoin::SpentInBlock, InputCoin::SpentInMempool(coin(100_000))),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_REJECTED, "txn-mempool-conflict")
        );
        // Validly signed mempool replacement still falls through to SpentInBlock on the other input.
        assert_eq!(
            check_owned_inputs(
                &signed_in0_tx,
                &scan(InputCoin::SpentInMempool(coin(100_000)), InputCoin::SpentInBlock),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_ERROR, "bad-txns-inputs-missingorspent")
        );

        // 3. Mempool conflict (bad script at index 1) beats bad unspent script at index 0.
        assert_eq!(
            check_owned_inputs(
                &unsigned_tx,
                &scan(InputCoin::Unspent(coin(100_000)), InputCoin::SpentInMempool(coin(100_000))),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_REJECTED, "txn-mempool-conflict")
        );

        // 4. SpentInBlock at index 1 beats bad unspent script at index 0.
        assert_eq!(
            check_owned_inputs(
                &unsigned_tx,
                &scan(InputCoin::Unspent(coin(100_000)), InputCoin::SpentInBlock),
                0
            )
            .unwrap_err(),
            RpcError::new(RPC_TRANSACTION_ERROR, "bad-txns-inputs-missingorspent")
        );

        // An immature coinbase's coin comes after an input spent in a block and before the sums.
        let mined = |depth| OwnedCoin {
            coinbase_depth: Some(depth),
            ..coin(100_000)
        };
        let over_tx = Tx::new(make_tx(300_000));
        let check = |a, b| check_owned_inputs(&over_tx, &scan(a, b), 0).unwrap_err();
        assert_eq!(
            check(InputCoin::Unspent(mined(1)), InputCoin::SpentInBlock),
            RpcError::new(RPC_TRANSACTION_ERROR, "bad-txns-inputs-missingorspent")
        );
        assert_eq!(
            check(InputCoin::Unspent(mined(100)), InputCoin::Unspent(mined(99))),
            RpcError::new(
                RPC_TRANSACTION_REJECTED,
                "bad-txns-premature-spend-of-coinbase, tried to spend coinbase at depth 99"
            )
        );
        assert_eq!(
            check(InputCoin::Unspent(mined(100)), InputCoin::Unspent(coin(100_000))),
            RpcError::new(
                RPC_TRANSACTION_REJECTED,
                "bad-txns-in-belowout, value in (0.002) < value out (0.003)"
            )
        );

        // 5. Value-in < value-out beats unspent input scripts on two unsigned own inputs.
        let over_tx = Tx::new(make_tx(300_000_000));
        assert_eq!(
            check_owned_inputs(
                &over_tx,
                &scan(InputCoin::Unspent(coin(100_000_000)), InputCoin::Unspent(coin(100_000_000))),
                1
            )
            .unwrap_err(),
            RpcError::new(
                RPC_TRANSACTION_REJECTED,
                "bad-txns-in-belowout, value in (2.00) < value out (3.00)"
            )
        );

        // 6. Unspent input script check beats max_tx_fee limit.
        let err = check_owned_inputs(
            &unsigned_tx,
            &scan(InputCoin::Unspent(coin(100_000)), InputCoin::Unspent(coin(100_000))),
            1,
        )
        .unwrap_err();
        assert_eq!(err.code(), RPC_TRANSACTION_REJECTED);
        assert!(format!("{err:?}").contains("mandatory-script-verify-flag-failed"), "{err:?}");
    }

    #[test]
    fn processed_cap_never_leads_wallet_after_reorg_or_mid_rpc_switch() {
        use dashcore::BlockHash as CoreHash;
        use std::collections::HashMap;
        use std::sync::atomic::AtomicUsize;

        let rt = test_runtime();
        let hash = |branch: u8, h: u32| {
            let mut b = [0u8; 32];
            b[0] = branch;
            b[1..5].copy_from_slice(&h.to_le_bytes());
            CoreHash::from_byte_array(b)
        };
        let chain_a: HashMap<CoreHash, u32> = (0..=106).map(|h| (hash(1, h), h)).collect();
        let mut chain_b: HashMap<CoreHash, u32> = (0..=104).map(|h| (hash(1, h), h)).collect();
        for h in 105..=108 {
            chain_b.insert(hash(2, h), h);
        }
        let locator_a =
            vec![hash(1, 106), hash(1, 105), hash(1, 104), hash(1, 103), hash(1, 95), hash(1, 89)];

        // Steady state on A: cap equals cached = synced = 106.
        let snap_a = WalletSyncSnapshot {
            synced_height: 106,
            locators: vec![(1, locator_a.clone())],
        };
        let (cap, anchors) = rt
            .block_on(resolve_cap_with(106, Some(&snap_a), |h| {
                let res = chain_a.get(&h).copied();
                async move { Ok(res) }
            }))
            .unwrap();
        assert_eq!(cap, 106);
        assert_eq!(anchors, vec![(106, hash(1, 106))]);

        // T0: store already switched to B (fork 104), before rewind and before progress update.
        let (cap, anchors) = rt
            .block_on(resolve_cap_with(106, Some(&snap_a), |h| {
                let res = chain_b.get(&h).copied();
                async move { Ok(res) }
            }))
            .unwrap();
        assert_eq!(cap, 104, "must cap at fork before rewind lowers synced_height");
        assert_eq!(anchors, vec![(104, hash(1, 104))]);

        // Deep reorg (fork 90): locator's first active entry is 89 <= 90.
        let deep_b: HashMap<CoreHash, u32> = (0..=90).map(|h| (hash(1, h), h)).collect();
        let (cap, _) = rt
            .block_on(resolve_cap_with(106, Some(&snap_a), |h| {
                let res = deep_b.get(&h).copied();
                async move { Ok(res) }
            }))
            .unwrap();
        assert_eq!(cap, 89);

        // Complete departure (no locator entry on active chain): cap drops to 0.
        let (cap, anchors) =
            rt.block_on(resolve_cap_with(106, Some(&snap_a), |_| async { Ok(None) })).unwrap();
        assert_eq!(cap, 0);
        assert!(anchors.is_empty());

        // No locator: the cap is the block before the birth. One wallet has scanned to 106 on a
        // branch nobody knows, one has scanned nothing, one is born above the tip.
        for (birth, synced_height, expected) in [(1, 106, 0), (105, 104, 104), (200, 199, 106)] {
            let snap = WalletSyncSnapshot {
                synced_height,
                locators: vec![(birth, Vec::new())],
            };
            let (cap, _) =
                rt.block_on(resolve_cap_with(106, Some(&snap), |_| async { Ok(None) })).unwrap();
            assert_eq!(cap, expected, "birth {birth}");
        }

        // T3: wallet scanned B108, cache still lagging at 104 -> cap stays <= cache.
        let snap_b = WalletSyncSnapshot {
            synced_height: 108,
            locators: vec![(1, vec![hash(2, 108), hash(2, 107)])],
        };
        let (cap, _) = rt
            .block_on(resolve_cap_with(104, Some(&snap_b), |h| {
                let res = chain_b.get(&h).copied();
                async move { Ok(res) }
            }))
            .unwrap();
        assert_eq!(cap, 104);

        // No wallet loaded -> cached passes through untouched.
        let (cap, _) = rt.block_on(resolve_cap_with(106, None, |_| async { Ok(None) })).unwrap();
        assert_eq!(cap, 106);

        // Mid-RPC reorg: active chain is A during first resolution, switches to B before op;
        // recheck detects A106 left active chain and retries with cap 104.
        let switched = AtomicBool::new(false);
        let op_calls = AtomicUsize::new(0);
        let chosen = rt
            .block_on(run_with_cap_recheck(
                106,
                || {
                    let s = snap_a.clone();
                    async move { Some(s) }
                },
                |h| {
                    let map = if switched.load(Ordering::SeqCst) {
                        &chain_b
                    } else {
                        &chain_a
                    };
                    let res = map.get(&h).copied();
                    async move { Ok(res) }
                },
                |cap| {
                    let n = op_calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        switched.store(true, Ordering::SeqCst);
                    }
                    async move { Ok(cap) }
                },
            ))
            .unwrap();
        assert_eq!(chosen, Some(104));
        assert_eq!(op_calls.load(Ordering::SeqCst), 2);
    }
}
