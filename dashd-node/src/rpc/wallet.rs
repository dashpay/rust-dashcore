// SPDX-License-Identifier: MIT

//! The node as its wallets see it: [`WalletChain`] (Core's `interfaces::Chain`) over what the RPC
//! commands read. The chain is V's last published view; what Core reads together under `cs_main`
//! is one turn of V. The answers after shutdown detached the slots are Core's for a node without
//! that part.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, Weak};

use dash_chain::{BlockId, ChainReader, EntryView, SporkView as _, Status};
use dash_clock::{Clock as _, SystemClock};
use dash_consensus::ctx::{Deployment, DeploymentPos, DeploymentView as _};
use dash_consensus::{Block, Tx, TxRef};
use dash_dml::specialtx::trivial::collateral_amount;
use dash_evo::locks::IsdLock;
use dash_primitives::{BlockHash, MnType as PayloadMnType, OutPoint, SpecialPayload, TxHash};
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_chainstate::chain::{
    ActorReply, Blocking, ChainHandle, ChainLockSig, ChainQuery, ChainView, ChainViewHandle, Cont,
    Outcome, RemovalReason, Ticket, Tickets, ValidationInterface, ValidationSignals, WaitError,
    guess_verification_progress,
};
use dashd_indexes::{FilterIndexReader as _, FilterQuery, FilterType};
use dashd_mempool::accept::view::{PackageCoins, mempool_view_coin};
use dashd_mempool::fee::{FeeCalculation, FeeEstimateHorizon, FeeReason as PoolFeeReason};
use dashd_mempool::options::MemPoolOptions;
use dashd_mempool::policy::special::is_standard_special_tx;
use dashd_mempool::pool::{EntryMetadata, PoolState};
use dashd_rpc::mempool::broadcast_wallet_transaction;
use dashd_wallet_api::{
    Amount, Ancestry, BlockInfo, BlockKey, BlockMeta, ChainCoin, ChainError, ChainNotifications,
    FeeEstimate, FeeReason, Handler, MempoolRemovalReason, Script, WalletChain,
};

use super::mempool::NodeBroadcast;
use super::{ChainSlot, NetSlot, SyncSlot, block_pos, index_read};
use crate::coinjoin::adapters::{floor_ancestor_hash, has_chain_lock};
use crate::wallet::WalletHost;

const V24: Deployment = Deployment::Versionbits(DeploymentPos::V24);

/// A wallet whose queue reaches the first number of blocks stops the node's notifications after the
/// block that got it there, until it is down to the second. Core's wallet is never more than about ten callbacks behind.
// Core: validation.cpp:3747-3752
const HOLD_AT: usize = 32;
const RELEASE_AT: usize = 16;

/// The wallets' own queues of the node's events. A wallet that is unloaded, fails or panics no
/// longer counts, and after a shutdown there is none left.
pub trait Backlog: Send + Sync {
    /// The blocks queued and not applied, for the slowest loaded wallet.
    fn backlog(&self) -> usize;
    /// Runs `f` once the backlog is at or below `n`, for whatever reason, and at once if it is
    /// already: nothing comes between the look at the backlog and the wait. The node's
    /// notifications stand still until `f` is run or dropped.
    fn on_backlog_below(&self, n: usize, f: Box<dyn FnOnce() + Send>);
}

/// The node's [`WalletChain`], one for all its wallets.
pub struct NodeWalletChain {
    slot: Arc<ChainSlot>,
    sync: Arc<SyncSlot>,
    broadcast: NodeBroadcast,
    host: WalletHost,
    backlog: Arc<OnceLock<Weak<dyn Backlog>>>,
    /// Until [`started`](Self::started).
    starting: AtomicBool,
}

impl NodeWalletChain {
    pub fn new(
        slot: Arc<ChainSlot>,
        net: Arc<NetSlot>,
        sync: Arc<SyncSlot>,
        host: WalletHost,
    ) -> NodeWalletChain {
        NodeWalletChain {
            broadcast: NodeBroadcast {
                chain: Arc::clone(&slot),
                net,
            },
            slot,
            sync,
            host,
            backlog: Arc::default(),
            starting: AtomicBool::new(true),
        }
    }

    /// The node is ready: from here a read waits its turn on V.
    pub fn started(&self) {
        self.starting.store(false, Ordering::Relaxed);
    }

    /// Makes the node wait for `backlog`'s wallets when they fall behind.
    pub fn wait_for(&self, backlog: Weak<dyn Backlog>) {
        let set = self.backlog.set(backlog);
        debug_assert!(set.is_ok(), "one service has the chain");
    }

    pub(crate) fn host(&self) -> &WalletHost {
        &self.host
    }

    fn chain(&self) -> Option<ChainHandle> {
        self.slot.slot().as_ref().map(|writer| writer.chain.clone())
    }

    /// The published chain with a tip.
    fn active(&self) -> Option<Active> {
        let chain = self.chain()?;
        let view = chain.view();
        view.snap.has_tip().then(|| Active {
            reader: chain.reader().clone(),
            view,
        })
    }

    /// Sends V `f`. While the node starts, V may hold other commands until init has gone on.
    fn send<T: Send + 'static>(
        &self,
        chain: &ChainHandle,
        f: impl FnOnce(&ChainQuery<'_>) -> T + Send + 'static,
    ) -> ActorReply<T> {
        match self.starting.load(Ordering::Relaxed) {
            true => chain.startup_query(f),
            false => chain.query(f),
        }
    }

    /// `f` in one turn of V; none once V has stopped.
    fn query<T: Send + 'static>(
        &self,
        f: impl FnOnce(&ChainQuery<'_>) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        self.send(&self.chain()?, f).recv().ok().flatten()
    }

    /// `f` over the pool, or none without one.
    fn pool<R>(&self, f: impl FnOnce(&PoolState) -> R) -> Option<R> {
        let pool = self.slot.mempool.lock().unwrap_or_else(PoisonError::into_inner).clone()?;
        let _order = LockOrderGuard::enter(LockRank::Mempool);
        let state = pool.pool().read();
        Some(f(&state))
    }

    /// The pool's options, Core's defaults without a pool.
    fn pool_options(&self) -> MemPoolOptions {
        self.pool(|pool| *pool.options()).unwrap_or_default()
    }
}

/// The active chain at one moment.
struct Active {
    view: Arc<ChainView>,
    reader: ChainReader,
}

impl Active {
    fn at(&self, height: i32) -> Option<EntryView> {
        self.reader.entry(self.view.snap.active.at(u32::try_from(height).ok()?)?)
    }

    fn lookup(&self, hash: &BlockHash) -> Option<EntryView> {
        self.reader.entry(self.reader.lookup(hash)?)
    }
}

fn height(e: &EntryView) -> i32 {
    i32::try_from(e.height).expect("a height fits")
}

fn key(e: &EntryView) -> BlockKey {
    BlockKey {
        hash: e.hash,
        height: height(e),
    }
}

fn wait_error(e: WaitError) -> ChainError {
    match e {
        WaitError::WaitOnVFromNoWaitTask => ChainError::NoWait,
        _ => ChainError::Stopped,
    }
}

/// Whether `tx` is a ProRegTx whose own output `n` is the masternode's collateral.
// Core: evo/deterministicmns.cpp:1150-1173 IsProTxWithCollateral
pub fn is_own_collateral(tx: &Tx, n: u32) -> bool {
    let Some(Ok(payload)) = tx.payload() else {
        return false;
    };
    let SpecialPayload::ProviderRegister(p) = payload.payload() else {
        return false;
    };
    let amount = match p.mn_type() {
        PayloadMnType::Regular => collateral_amount(dash_dml::MnType::Regular),
        PayloadMnType::Evo => collateral_amount(dash_dml::MnType::Evo),
        PayloadMnType::Unknown(_) => return false,
    };
    payload.is_complete()
        && p.collateral_hash().is_null()
        && p.collateral_index() == n
        && tx.outputs().get(n as usize).is_some_and(|out| out.value() == amount)
}

/// `CTxMemPool::CalculateDescendantMaximum`: the most descendants of any of `txid`'s oldest
/// ancestors in the pool.
// Core: txmempool.cpp CalculateDescendantMaximum
fn descendant_maximum(pool: &PoolState, txid: &TxHash) -> u64 {
    let (mut next, mut seen, mut most) = (vec![*txid], std::collections::HashSet::new(), 0);
    while let Some(txid) = next.pop() {
        if !seen.insert(txid) {
            continue;
        }
        let entry = &pool.entries()[&txid];
        if entry.parents().is_empty() {
            most = most.max(entry.descendants().count);
        }
        next.extend(entry.parents());
    }
    most
}

fn fee_reason(reason: PoolFeeReason) -> FeeReason {
    match reason {
        PoolFeeReason::None => FeeReason::None,
        PoolFeeReason::HalfEstimate => FeeReason::HalfEstimate,
        PoolFeeReason::FullEstimate => FeeReason::FullEstimate,
        PoolFeeReason::DoubleEstimate => FeeReason::DoubleEstimate,
        PoolFeeReason::Conservative => FeeReason::Conservative,
        PoolFeeReason::MempoolMin => FeeReason::MempoolMin,
        PoolFeeReason::PayTxFee => FeeReason::PayTxFee,
        PoolFeeReason::Fallback => FeeReason::Fallback,
        PoolFeeReason::Required => FeeReason::Required,
    }
}

// Core: node/interfaces.cpp:1374-1723 ChainImpl
impl WalletChain for NodeWalletChain {
    fn tip(&self) -> Option<BlockKey> {
        let tip = self.active()?.view.snap.tip;
        Some(BlockKey {
            hash: tip.tip_hash,
            height: i32::try_from(tip.tip_height).expect("a height fits"),
        })
    }

    fn block_hash(&self, height: i32) -> Option<BlockHash> {
        Some(self.active()?.at(height)?.hash)
    }

    fn find_block(&self, hash: &BlockHash) -> Option<BlockMeta> {
        let active = self.active()?;
        let entry = active.lookup(hash)?;
        let chain = &active.view.snap.active;
        let next = chain.next(entry.id, &active.reader);
        Some(BlockMeta {
            key: key(&entry),
            time: entry.header.time().into(),
            max_time: entry.time_max.into(),
            mtp: entry.mtp,
            in_active_chain: chain.contains(entry.id, &active.reader),
            next: next.and_then(|id| active.reader.entry(id)).map(|e| e.hash),
            has_data: entry.status.has(Status::HAVE_DATA),
        })
    }

    fn read_block(&self, hash: &BlockHash) -> Result<Option<Arc<Block>>, ChainError> {
        let (reader, files) = {
            let slot = self.slot.slot();
            let writer = slot.as_ref().ok_or(ChainError::Stopped)?;
            (writer.chain.reader().clone(), writer.files.clone())
        };
        let entry = reader.lookup(hash).and_then(|id| reader.entry(id));
        let (Some(entry), Some(files)) = (entry, files) else {
            return Ok(None);
        };
        if !entry.status.has(Status::HAVE_DATA) {
            return Ok(None);
        }
        files.read_block(block_pos(&entry), hash).map(Some).map_err(|e| {
            tracing::error!("{e}");
            ChainError::Io(e)
        })
    }

    fn have_block_on_disk(&self, height: i32) -> bool {
        let entry = self.active().and_then(|active| active.at(height));
        entry.is_some_and(|e| e.status.has(Status::HAVE_DATA) && e.n_tx > 0)
    }

    fn has_blocks(&self, hash: &BlockHash, min_height: i32, max_height: Option<i32>) -> bool {
        let Some(reader) = self.chain().map(|chain| chain.reader().clone()) else {
            return false;
        };
        let mut next = reader.lookup(hash).and_then(|id| reader.entry(id));
        if let (Some(entry), Some(max)) = (&next, max_height)
            && height(entry) >= max
        {
            next = u32::try_from(max)
                .ok()
                .and_then(|max| reader.ancestor(entry.id, max))
                .and_then(|id| reader.entry(id));
        }
        while let Some(entry) = next.filter(|e| e.status.has(Status::HAVE_DATA)) {
            let Some(prev) = entry.prev.filter(|_| height(&entry) > min_height) else {
                return true;
            };
            next = reader.entry(prev);
        }
        false
    }

    fn have_pruned(&self) -> bool {
        self.query(|q| Some(q.have_pruned)).unwrap_or(false)
    }

    fn tip_locator(&self) -> Vec<BlockHash> {
        self.active().map_or_else(Vec::new, |a| a.reader.locator(Some(a.view.snap.tip.tip)))
    }

    fn active_chain_locator(&self, hash: &BlockHash) -> Vec<BlockHash> {
        self.chain().map_or_else(Vec::new, |chain| {
            let reader = chain.reader();
            reader.lookup(hash).map_or_else(Vec::new, |id| reader.locator(Some(id)))
        })
    }

    fn find_locator_fork(&self, locator: &[BlockHash]) -> Option<i32> {
        let active = self.active()?;
        let fork = active.view.snap.active.fork_in_global_index(locator, &active.reader);
        active.reader.entry(fork).map(|e| height(&e))
    }

    // Core: chain.cpp:72-78 FindEarliestAtLeast
    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Option<BlockKey> {
        let active = self.active()?;
        let end = i32::try_from(active.view.snap.tip.tip_height).ok()? + 1;
        let (mut low, mut high) = (min_height.clamp(0, end), end);
        while low < high {
            let middle = low + (high - low) / 2;
            if i64::from(active.at(middle)?.time_max) < min_time {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        active.at(low).map(|e| key(&e))
    }

    fn find_ancestor_by_height(&self, hash: &BlockHash, height: i32) -> Option<BlockKey> {
        let chain = self.chain()?;
        let reader = chain.reader();
        let ancestor = reader.ancestor(reader.lookup(hash)?, u32::try_from(height).ok()?)?;
        reader.entry(ancestor).map(|e| key(&e))
    }

    fn is_ancestor(&self, hash: &BlockHash, ancestor: &BlockHash) -> bool {
        let at = |reader: &ChainReader| {
            let entry = reader.entry(reader.lookup(ancestor)?)?;
            Some(reader.ancestor(reader.lookup(hash)?, entry.height)? == entry.id)
        };
        self.chain().and_then(|chain| at(chain.reader())).unwrap_or(false)
    }

    fn find_common_ancestor(&self, a: &BlockHash, b: &BlockHash) -> Option<BlockKey> {
        let chain = self.chain()?;
        let reader = chain.reader();
        let fork = reader.try_lca(reader.lookup(a)?, reader.lookup(b)?).ok().flatten()?;
        reader.entry(fork).map(|e| key(&e))
    }

    fn guess_verification_progress(&self, hash: &BlockHash) -> f64 {
        let hash = *hash;
        // Core's `time(nullptr)`: never the mock time.
        let now = SystemClock.node_now().secs();
        let progress = self.query(move |q| {
            let reader = q.chain.reader();
            let e = reader.entry(reader.lookup(&hash)?)?;
            let data = &q.chain.params().chain_tx_data;
            Some(guess_verification_progress(data, q.idx.n_chain_tx(e.id), e.header.time(), now))
        });
        progress.unwrap_or(0.0)
    }

    fn is_initial_block_download(&self) -> bool {
        self.chain().is_none_or(|chain| chain.view_handle().ibd_service_cache())
    }

    fn is_ready_to_broadcast(&self) -> bool {
        self.chain().is_some_and(|chain| !chain.loading().any())
            && !self.is_initial_block_download()
    }

    fn is_v24_active(&self) -> bool {
        let active = self.query(|q| {
            let tip = q.chain.private_tip().map(|(tip, _)| tip.id);
            Some(q.deployments.active_after(tip, V24))
        });
        active.unwrap_or(false)
    }

    fn has_block_filter_index(&self) -> bool {
        self.slot.filter_index(FilterType::Basic.name()).is_ok()
    }

    fn block_filter_matches_any(&self, hash: &BlockHash, elements: &[Script]) -> Option<bool> {
        let index = self.slot.filter_index(FilterType::Basic.name()).ok()?;
        let filter = index_read(index.filter(&self.slot.filter_block(hash)?))?;
        let mut query = FilterQuery::new();
        for element in elements {
            query.push(element);
        }
        // Core's `MatchAny` on a filter that does not decode throws.
        filter.match_any(&query).map_err(|e| tracing::error!("{e}")).ok()
    }

    // Core: node/coin.cpp:12-24 FindCoins
    fn find_coins(&self, coins: &mut BTreeMap<OutPoint, Option<ChainCoin>>) {
        coins.values_mut().for_each(|coin| *coin = None);
        let read = self.slot.slot().as_ref().and_then(|w| w.coins.clone());
        let pool = self.slot.mempool.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let (Some(read), outs) = (read, coins.keys().copied().collect::<Vec<_>>()) else {
            return;
        };
        let found = self.query(move |_| {
            let find = |pool: &PoolState| {
                let package = PackageCoins::default();
                let mut base = |out: &OutPoint| {
                    let aborted = |_| dashd_chainstate::chain::Fatal::new("the coins do not read");
                    read(out).map(|(coin, _)| coin).map_err(aborted)
                };
                outs.iter()
                    .map(|out| mempool_view_coin(&package, pool, out, &mut base).ok().flatten())
                    .map(|coin| {
                        coin.map(|coin| ChainCoin {
                            value: coin.value(),
                            script: coin.script_pubkey().to_vec(),
                            height: coin.height() as i32,
                            coinbase: coin.is_coinbase(),
                        })
                    })
                    .collect::<Vec<_>>()
            };
            let _order = LockOrderGuard::enter(LockRank::Mempool);
            Some(match pool {
                Some(pool) => find(&pool.pool().read()),
                None => find(&PoolState::default()),
            })
        });
        for (coin, found) in coins.values_mut().zip(found.into_iter().flatten()) {
            *coin = found;
        }
    }

    fn is_in_mempool(&self, txid: &TxHash) -> bool {
        self.pool(|pool| pool.exists(txid)).unwrap_or(false)
    }

    fn has_descendants_in_mempool(&self, txid: &TxHash) -> bool {
        let count = |pool: &PoolState| pool.get_iter(txid).map(|e| e.descendants().count);
        self.pool(count).flatten().is_some_and(|count| count > 1)
    }

    // Core: txmempool.cpp GetTransactionAncestry
    fn transaction_ancestry(&self, txid: &TxHash) -> Ancestry {
        let ancestry = self.pool(|pool| {
            let ancestors = pool.get_iter(txid)?.ancestors();
            Some(Ancestry {
                ancestors: ancestors.count,
                descendants: descendant_maximum(pool, txid),
                ancestor_size: ancestors.size,
                ancestor_fees: ancestors.modified_fees,
            })
        });
        ancestry.flatten().unwrap_or_default()
    }

    fn package_limits(&self) -> (u32, u32) {
        let limits = self.pool_options().limits;
        // Core's `unsigned int` out of an `int64_t`.
        (limits.ancestor_count as u32, limits.descendant_count as u32)
    }

    fn check_chain_limits(&self, tx: &TxRef) -> Result<(), String> {
        let checked = self.pool(|pool| {
            let entry = pool.new_entry(Arc::clone(tx), EntryMetadata::default());
            pool.calculate_mem_pool_ancestors(&entry, &pool.options().limits, true)
                .map(drop)
                .map_err(|e| e.to_string())
        });
        checked.unwrap_or(Ok(()))
    }

    fn broadcast_transaction(
        &self,
        tx: &TxRef,
        max_tx_fee: Amount,
        relay: bool,
    ) -> Result<(), String> {
        broadcast_wallet_transaction(&*self.slot, &self.broadcast, tx, max_tx_fee, relay)
    }

    fn is_non_standard_special_tx(&self, tx: &TxRef) -> Option<String> {
        let standard = self.pool(|pool| pool.options().require_standard).unwrap_or(false);
        if !standard {
            return None;
        }
        is_standard_special_tx(tx).err().map(str::to_owned)
    }

    fn estimate_smart_fee(&self, blocks: u32, conservative: bool) -> FeeEstimate {
        let mut calc = FeeCalculation::default();
        let blocks = i32::try_from(blocks).unwrap_or(i32::MAX);
        let estimator = self.pool(|pool| pool.fee_estimator().cloned()).flatten();
        let rate_per_kb =
            estimator.map_or(0, |e| e.estimate_smart_fee(blocks, Some(&mut calc), conservative));
        FeeEstimate {
            rate_per_kb,
            returned_target: u32::try_from(calc.returned_target).unwrap_or(0),
            reason: fee_reason(calc.reason),
        }
    }

    fn estimate_max_blocks(&self) -> u32 {
        let estimator = self.pool(|pool| pool.fee_estimator().cloned()).flatten();
        estimator.map_or(0, |e| e.highest_target_tracked(FeeEstimateHorizon::LongHalflife))
    }

    fn mempool_min_fee(&self) -> Amount {
        self.pool(PoolState::get_min_fee).unwrap_or(0)
    }

    fn relay_min_fee(&self) -> Amount {
        self.pool_options().min_relay_feerate
    }

    fn relay_incremental_fee(&self) -> Amount {
        self.pool_options().incremental_relay_feerate
    }

    fn relay_dust_fee(&self) -> Amount {
        self.pool_options().dust_relay_feerate
    }

    fn is_instant_send_locked(&self, txid: &TxHash) -> bool {
        let Some(isman) = self.slot.isman().clone() else {
            return false;
        };
        isman.is_locked(txid).unwrap_or_else(|e| {
            tracing::error!(target: "instantsend", "IsLocked: {e}");
            false
        })
    }

    fn has_chain_lock(&self, height: i32, hash: &BlockHash) -> bool {
        let sporks = self.sync.sporks.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let (Some(sporks), Some(chain)) = (sporks, self.chain()) else {
            return false;
        };
        let (view, floor) = (chain.view_handle(), chain.view().snap.cl_floor);
        let enabled = sporks.0.chainlocks_enabled();
        has_chain_lock(enabled, floor, height, hash, floor_ancestor_hash(&view))
    }

    fn list_mn_collaterals(&self, outputs: &[(TxRef, u32)]) -> Result<Vec<OutPoint>, ChainError> {
        let chain = self.chain().ok_or(ChainError::Stopped)?;
        let list = self.send(&chain, |q| q.evo_view().tip_list()).recv().map_err(wait_error)?;
        let list = list.map_err(|e| ChainError::Io(e.to_string()))?;
        let outpoints = outputs.iter().filter_map(|(tx, n)| {
            let outpoint = OutPoint::new(tx.txid(), *n);
            let used = is_own_collateral(tx, *n) || list.get_by_collateral(&outpoint).is_some();
            used.then_some(outpoint)
        });
        Ok(outpoints.collect())
    }

    fn handle_notifications(&self, sink: Arc<dyn ChainNotifications>) -> Box<dyn Handler> {
        let registered = self.slot.slot().as_ref().map(|writer| {
            let listener: Arc<dyn ValidationInterface> = Arc::new(Notifications {
                sink,
                view: writer.chain.view_handle(),
                reader: writer.chain.reader().clone(),
                backlog: Arc::clone(&self.backlog),
                tickets: writer.signals.tickets(),
            });
            writer.signals.register(Arc::clone(&listener));
            (writer.signals.clone(), listener)
        });
        Box::new(Registration(registered))
    }

    fn sync_notifications(&self) -> Result<(), ChainError> {
        let signals = self.slot.slot().as_ref().map(|writer| writer.signals.clone());
        signals.ok_or(ChainError::Stopped)?.sync(&mut Blocking).map_err(wait_error)
    }

    /// The sink is called without the pool's lock, so it may ask for the pool again. The caller
    /// has the wallet's lock for the whole call, so a removal after the pool was read, which goes
    /// through the wallet's queue, is applied after the additions here.
    ///
    /// Parents come before their children: a wallet that hears of a spender before it knows the
    /// coin passes over it, and would then take the coin for unspent (AD-WL2-7).
    fn request_mempool_transactions(&self, sink: &dyn ChainNotifications) {
        let txs = self.pool(|pool| {
            let entries = pool.entries().values();
            let txs: Vec<_> = entries.map(|e| (e.ancestors().count, Arc::clone(e.tx()))).collect();
            (txs, pool.sequence())
        });
        let (mut txs, sequence) = txs.unwrap_or_default();
        txs.sort_by_key(|(ancestors, _)| *ancestors);
        for (_, tx) in &txs {
            sink.transaction_added_to_mempool(tx, 0, sequence);
        }
    }

    fn scans_for_wallets(&self) -> bool {
        false
    }

    fn shutdown_requested(&self) -> bool {
        self.host.shutdown_requested()
    }

    fn init_message(&self, message: &str) {
        self.host.init_message(message);
    }

    fn init_warning(&self, message: &str) {
        self.host.init_warning(message);
    }

    fn set_misc_warning(&self, warning: &str) {
        self.host.set_misc_warning(warning);
    }

    fn init_error(&self, message: &str) {
        self.host.init_error(message);
    }

    /// Core's node without a window shows nothing.
    fn show_progress(&self, _title: &str, _progress: i32, _resume_possible: bool) {}

    fn settings_list(&self, name: &str) -> Vec<String> {
        self.host.settings_list(name)
    }

    fn rw_setting(&self, name: &str) -> Option<String> {
        self.host.rw_setting(name)
    }

    fn update_rw_setting(&self, name: &str, value: Option<String>, write: bool) -> bool {
        self.host.update_rw_setting(name, value, write)
    }

    fn run_later(&self, name: &str, delay_secs: i64, f: Box<dyn FnOnce() + Send>) {
        self.host.run_later(name, delay_secs, f);
    }

    fn now(&self) -> i64 {
        self.host.now()
    }
}

/// `NotificationsProxy`: V's queued signals as a wallet hears them.
// Core: node/interfaces.cpp:1278-1314
struct Notifications {
    sink: Arc<dyn ChainNotifications>,
    view: ChainViewHandle,
    reader: ChainReader,
    backlog: Arc<OnceLock<Weak<dyn Backlog>>>,
    tickets: Tickets,
}

/// Lets the node's notifications go on when dropped: a wallet that is gone keeps nobody waiting.
struct Release(Option<Ticket>);

impl Drop for Release {
    fn drop(&mut self) {
        if let Some(ticket) = self.0.take() {
            ticket.complete(Outcome::Done);
        }
    }
}

impl Notifications {
    fn info(&self, block: &Arc<Block>, id: BlockId) -> BlockInfo {
        let entry = self.reader.entry(id).expect("a signalled block is indexed");
        BlockInfo {
            key: key(&entry),
            prev: entry.header.prev_hash(),
            time: entry.header.time().into(),
            max_time: entry.time_max.into(),
            data: Arc::clone(block),
        }
    }
}

impl ValidationInterface for Notifications {
    fn transaction_added_to_mempool(&self, tx: &TxRef, accept_time: i64, sequence: u64) {
        self.sink.transaction_added_to_mempool(tx, accept_time, sequence);
    }

    fn transaction_removed_from_mempool(&self, tx: &TxRef, reason: RemovalReason, sequence: u64) {
        let reason = match reason {
            RemovalReason::Reorg => MempoolRemovalReason::Reorg,
            RemovalReason::Block => MempoolRemovalReason::Block,
            RemovalReason::Conflict => MempoolRemovalReason::Conflict,
            RemovalReason::Expiry => MempoolRemovalReason::Expiry,
            RemovalReason::SizeLimit => MempoolRemovalReason::SizeLimit,
            RemovalReason::Manual => MempoolRemovalReason::Manual,
        };
        self.sink.transaction_removed_from_mempool(tx, reason, sequence);
    }

    fn updated_block_tip(&self, _new: BlockId, _fork: Option<BlockId>, _ibd: bool) {
        self.sink.updated_block_tip();
    }

    /// While V holds commands for startup's ABC, the wallets hold nobody: V would wait for these
    /// notifications, and a wallet that reads the chain waits for V.
    fn block_connected(&self, block: &Arc<Block>, id: BlockId) -> Cont {
        self.sink.block_connected(&self.info(block, id));
        if self.view.holds_for_startup_abc() {
            return Cont::Done;
        }
        match self.backlog.get().and_then(Weak::upgrade) {
            Some(backlog) if backlog.backlog() >= HOLD_AT => {
                let (ticket, hold) = self.tickets.issue();
                let release = Release(Some(ticket));
                backlog.on_backlog_below(RELEASE_AT, Box::new(move || drop(release)));
                Cont::Pending(hold)
            }
            _ => Cont::Done,
        }
    }

    fn block_disconnected(&self, block: &Arc<Block>, id: BlockId) {
        self.sink.block_disconnected(&self.info(block, id));
    }

    fn chain_state_flushed(&self, locator: &[BlockHash]) {
        self.sink.chain_state_flushed(locator);
    }

    fn notify_chain_lock(&self, id: BlockId, _sig: &Arc<ChainLockSig>) {
        let entry = self.reader.entry(id).expect("a signalled block is indexed");
        self.sink.notify_chain_lock(&key(&entry));
    }

    fn notify_transaction_lock(&self, tx: &TxRef, _islock: &Arc<IsdLock>) {
        self.sink.notify_transaction_lock(tx);
    }
}

/// `NotificationsHandlerImpl`; empty when the chain was gone at the registration.
struct Registration(Option<(ValidationSignals, Arc<dyn ValidationInterface>)>);

impl Handler for Registration {
    fn disconnect(self: Box<Self>) {}
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some((signals, listener)) = self.0.take() {
            signals.unregister(&listener);
        }
    }
}
