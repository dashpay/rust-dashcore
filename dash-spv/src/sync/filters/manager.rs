//! Filters manager for parallel sync.
//!
//! Downloads compact block filters (BIP 157/158), verifies them against headers,
//! and matches against wallet to identify blocks for download.
//! Emits FiltersStored, FiltersSyncComplete and BlocksNeeded events.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use dashcore::bip158::{BlockFilter, FilterQuery};
use dashcore::{BlockHash, ScriptBuf};

use super::batch::FiltersBatch;
use super::block_match_tracker::{BlockMatchTracker, BlockTrackResult};
use super::pipeline::FiltersPipeline;
use crate::bridge::headers::block_hash_from_base;
use crate::client::chain::{
    is_stop, lowest_known_birth, BirthReanchor, ChainNotice, ChainSub, Departure, PinnedChain,
    ReanchorOutcome, SubItem, WalletOpenCheck,
};
use crate::client::SpvFailStop;
use crate::error::{SyncError, SyncResult};
use crate::network::{NetworkManager, PeerId, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::chain_input::{checkpoint_locator, cut, frontier_at, locator_fork, Cut};
use crate::sync::filters::util::get_prev_filter_header;
use crate::sync::requests::ManagerRequests;
use crate::sync::{AppliedBlocks, FiltersProgress, SyncEvent, SyncManager, SyncState};
use crate::validation::{FilterValidationError, FilterValidationInput, FilterValidator};

use crate::sync::progress::ProgressPercentage;
use dash_chain::FailStop;
use dashcore::hash_types::FilterHeader;
use dashcore::hashes::sha256d;
use hex_conservative::DisplayHex;
use key_wallet_manager::{check_compact_filters_shard, FilterMatchKey, WalletId};
use key_wallet_manager::{RewindKind, WalletInterface};
use tokio::sync::RwLock;
use tokio::task::yield_now;

/// Fewest filters worth a task of their own.
const MATCH_CHUNK: usize = 256;

/// Filters a matching task checks between two yields.
const MATCH_PART: usize = 32;

/// Matches `filters` against the scripts and elements on tokio tasks, one per CPU. Each
/// task yields after every [`MATCH_PART`] filters, so peer readers and the timeout
/// monitor keep running during a scan on any runtime.
async fn match_filters(
    filters: &Arc<HashMap<FilterMatchKey, BlockFilter>>,
    scripts: Vec<ScriptBuf>,
    elements: Vec<Vec<u8>>,
    min_height: u32,
) -> BTreeSet<FilterMatchKey> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let shards = filters.len().div_ceil(MATCH_CHUNK).clamp(1, workers);
    let parts = filters.len().div_ceil(MATCH_PART).max(shards);
    let scripts: Arc<[ScriptBuf]> = scripts.into();
    let elements: Arc<[Vec<u8>]> = elements.into();
    let tasks: Vec<_> = (0..shards)
        .map(|shard| {
            let (filters, scripts, elements) =
                (Arc::clone(filters), Arc::clone(&scripts), Arc::clone(&elements));
            tokio::spawn(async move {
                let mut matches = BTreeSet::new();
                for part in (shard..parts).step_by(shards) {
                    matches.extend(check_compact_filters_shard(
                        &filters, &scripts, &elements, min_height, part, parts,
                    ));
                    yield_now().await;
                }
                matches
            })
        })
        .collect();
    let mut matches = BTreeSet::new();
    for task in tasks {
        matches.extend(task.await.expect("filter matching task panicked"));
    }
    matches
}

/// Rows to discard and the independently established forks still owed to the placed wallets: one to
/// each not shown on the chain, and one to each wallet its locator placed or whose applied block left it.
#[derive(Default)]
struct PendingCut {
    keep: Option<u32>,
    needs_locator: bool,
    wallet: Option<u32>,
    /// Each fork, under its wallet's removal count when owed: no later insert is owed it.
    placed: BTreeMap<(WalletId, u64), u32>,
    restore: Option<dashcore::BlockHash>,
}

impl PendingCut {
    fn keep_through(&mut self, height: u32, restore: Option<dashcore::BlockHash>) {
        if self.keep.is_none_or(|keep| height < keep) {
            self.keep = Some(height);
            self.restore = restore;
        } else if self.keep == Some(height) && self.restore.is_none() {
            self.restore = restore;
        }
    }
}

/// How a committed batch advances each wallet it scanned.
enum Checkpoint {
    /// Without a chain: the synced height alone.
    Height,
    /// The synced height with this locator of the batch's last block.
    Locator(Vec<dashcore::BlockHash>),
    /// Not now: the pinned chain holds another block at the batch's end, or none. The batch
    /// stays uncommitted.
    Hold,
}

/// How a rescan matched a block for one wallet.
#[derive(Clone, Copy, Debug)]
enum RescanMatch {
    /// Through the scripts derived by this pass, the newest that match.
    Scripts(u64),
    /// Through a filter element the batch had never been matched against.
    Element,
    /// The filter could not be decoded.
    DecodeFailure,
}

impl RescanMatch {
    /// The pass the match is compared against. Without a known pass the block
    /// is re-applied.
    fn pass(self) -> u64 {
        match self {
            RescanMatch::Scripts(pass) => pass,
            RescanMatch::Element | RescanMatch::DecodeFailure => UNKNOWN_PASS,
        }
    }
}

/// The hash of the filter that `batch` has for `block`.
fn filter_hash(batch: &FiltersBatch, block: &BlockHash) -> Option<sha256d::Hash> {
    let (_, filter) = batch.filters().iter().find(|(key, _)| key.hash() == block)?;
    Some(sha256d::Hash::hash(&filter.content))
}

/// Returns how `filter`, already matched by the rescan, matched the wallet's
/// untested `elements` or `by_pass`. An element wins over any script group,
/// because no earlier pass of the block can have seen it.
fn rescan_match(
    filter: Option<&BlockFilter>,
    key: &FilterMatchKey,
    by_pass: &DerivedScripts,
    elements: &[Vec<u8>],
) -> RescanMatch {
    let Some(filter) = filter else {
        return RescanMatch::DecodeFailure;
    };
    if !elements.is_empty() {
        let query: FilterQuery = elements.iter().map(Vec::as_slice).collect();
        match filter.match_any(key.hash(), &query) {
            Ok(true) => return RescanMatch::Element,
            Ok(false) => {}
            Err(_) => return RescanMatch::DecodeFailure,
        }
    }
    for (pass, scripts) in by_pass.iter().rev() {
        let query: FilterQuery = scripts.iter().map(|script| script.as_bytes()).collect();
        match filter.match_any(key.hash(), &query) {
            Ok(true) => return RescanMatch::Scripts(*pass),
            Ok(false) => {}
            Err(_) => return RescanMatch::DecodeFailure,
        }
    }
    RescanMatch::Element
}

/// Batch size for processing filters.
const BATCH_PROCESSING_SIZE: u32 = 5000;

/// One wallet's scripts to rescan, keyed by the block pass that derived them.
pub(super) type DerivedScripts = BTreeMap<u64, HashSet<ScriptBuf>>;

/// Pass for scripts of unknown origin. No pass is later, so every block they
/// match is re-applied.
const UNKNOWN_PASS: u64 = u64::MAX;

/// Snapshot of a behind wallet's compact-filter query inputs for a batch scan.
struct WalletScanState {
    /// The wallet these inputs belong to.
    id: WalletId,
    /// The wallet's committed sync checkpoint; heights at or below it are skipped.
    synced: u32,
    /// Monitored scriptPubKeys.
    scripts: Vec<ScriptBuf>,
    /// Bare `hash160` filter elements (owner/voting key hashes) a compact
    /// filter carries beyond the scriptPubKeys.
    elements: Vec<Vec<u8>>,
}

/// Maximum number of batches to scan ahead while waiting for blocks.
///
/// Each commit waits a network round trip for its matched blocks, so the lookahead
/// is what keeps blocks in flight. Blocks are drained first and in declaration
/// (height) order, so a deep lookahead no longer delays the committing batch.
const MAX_LOOKAHEAD_BATCHES: usize = 16;

/// Filters manager for downloading and matching compact block filters.
///
/// Generic over:
/// - `H: BlockHeaderStorage` for block hash lookups
/// - `FH: FilterHeaderStorage` for filter header verification
/// - `F: FilterStorage` for storing and loading filters
/// - `W: WalletInterface` for wallet operations
pub struct FiltersManager<
    H: BlockHeaderStorage,
    FH: FilterHeaderStorage,
    F: FilterStorage,
    W: WalletInterface,
> {
    /// Current progress of the manager.
    pub(super) progress: FiltersProgress,
    /// Block header storage (for block hash lookups).
    pub(super) header_storage: Arc<RwLock<H>>,
    /// Filter header storage (for verification).
    filter_header_storage: Arc<RwLock<FH>>,
    /// Filter storage (for storing filters).
    pub(super) filter_storage: Arc<RwLock<F>>,
    /// Wallet for matching filters.
    pub(super) wallet: Arc<RwLock<W>>,
    /// Pipeline for downloading filters.
    pub(super) filter_pipeline: FiltersPipeline,
    pub(super) requests: ManagerRequests,
    pub(super) senders: HashMap<u32, HashMap<BlockHash, PeerId>>,
    /// For the next batch to store: who sent a filter that does not match our header, by its block,
    /// and the filter's hash. Our header may be the wrong one.
    refused: HashMap<BlockHash, (PeerId, sha256d::Hash)>,
    /// Senders whose filter another peer's verified one for the same block has refuted, to report.
    pub(super) refuted: Vec<PeerId>,
    /// Completed batches waiting for verification and storage.
    pub(super) pending_batches: BTreeSet<FiltersBatch>,
    /// Next batch start height to store (for filter verification/storage).
    pub(super) next_batch_to_store: u32,

    // === Multi-batch processing state ===
    /// Active batches being processed (keyed by start_height).
    pub(super) active_batches: BTreeMap<u32, FiltersBatch>,
    /// Current block height being processed (for progress tracking).
    processing_height: u32,
    /// Per-block tracking state for matched blocks: in-flight blocks awaiting
    /// `BlockProcessed` and the per-wallet record of which wallets already
    /// have a given processed block applied.
    pub(super) tracker: BlockMatchTracker,
    /// The current filters scan, which each rescan reset bumps.
    pub(super) scan: u64,
    /// The chain subscriber [`SyncManager::run`] takes, and the client's fail-stop latch a
    /// refused wallet rewind trips; `None` in production until the chain is wired.
    pub(super) chain: Option<ChainSub>,
    fail: Option<Arc<SpvFailStop>>,
    /// The Reanchor for wallets born below the anchor.
    reanchor: Option<BirthReanchor>,
    warned: BTreeSet<(u32, u32)>,
    /// The block of the highest filter stored, in memory only: no store on another branch
    /// replaces it before a notice rewinds it.
    pub(super) frontier: Option<dashcore::BlockHash>,
    /// The scanning wallet's base when the scan has no stored filter frontier yet.
    pub(super) scan_checkpoint: Option<(u32, dashcore::BlockHash)>,
    /// The wallets behind the scan start, under their removal counts, when the seed was read.
    seed_wallets: BTreeSet<(WalletId, u64)>,
    /// Applied wallet blocks above the lowest committed scan, one per wallet insert, including
    /// competing hashes at a height.
    pub(crate) applied: AppliedBlocks,
    /// Earliest frontier to restore after storing a batch off the active header chain.
    pending_cut: Option<PendingCut>,
    /// The chain of the last notice handled: a commit stores each wallet's locator from it.
    pin: Option<PinnedChain>,
    /// The client's open check. A notice in the generation it placed the wallets on owes them
    /// their locators' forks: the run's first notice and each keeping notice. `None` owes none.
    pub(crate) open_check: Option<Arc<WalletOpenCheck>>,
    /// An entered generation the open check didn't place, and its wallets not yet placed.
    /// It also keeps wallets added since, not yet placed.
    pub(super) unplaced: Option<(crate::client::chain::ChainGen, BTreeSet<WalletId>)>,
    /// The wallets the last notice or tick found, first those the open check read (the first read
    /// when it read none, a test rig's only): one added since waits for the open rule.
    seen: Option<BTreeSet<(WalletId, u64)>>,
}

/// What came of verifying a filter batch.
enum Verified {
    /// It matches the stored filter headers and is stored.
    Stored,
    /// The filter headers don't reach its end yet.
    Waits,
    /// It does not match the stored filter headers.
    Refused(FilterValidationError),
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage, F: FilterStorage, W: WalletInterface>
    FiltersManager<H, FH, F, W>
{
    /// Create a new filters manager with the given storage references.
    pub async fn new(
        wallet: Arc<RwLock<W>>,
        header_storage: Arc<RwLock<H>>,
        filter_header_storage: Arc<RwLock<FH>>,
        filter_storage: Arc<RwLock<F>>,
    ) -> SyncResult<Self> {
        let committed_height = wallet.read().await.synced_height();
        let checks_derived_addresses = wallet.read().await.checks_derived_addresses();
        let stored_height = filter_storage.read().await.filter_tip_height().await?;
        let target_height = header_storage.read().await.get_tip_height().await.unwrap_or(0);
        let filter_header_tip =
            filter_header_storage.read().await.get_filter_tip_height().await?.unwrap_or(0);

        let mut initial_progress = FiltersProgress::default();
        initial_progress.update_committed_height(committed_height);
        initial_progress.update_stored_height(stored_height);
        initial_progress.update_target_height(target_height);
        initial_progress.update_filter_header_tip_height(filter_header_tip);

        Ok(Self {
            progress: initial_progress,
            header_storage,
            filter_header_storage,
            filter_storage,
            wallet,
            filter_pipeline: FiltersPipeline::new(),
            requests: ManagerRequests::default(),
            senders: HashMap::new(),
            refused: HashMap::new(),
            refuted: Vec::new(),
            pending_batches: BTreeSet::new(),
            next_batch_to_store: 0,
            // Multi-batch processing
            active_batches: BTreeMap::new(),
            processing_height: 0,
            tracker: BlockMatchTracker::new(checks_derived_addresses),
            scan: 0,
            chain: None,
            fail: None,
            reanchor: None,
            warned: BTreeSet::new(),
            frontier: None,
            scan_checkpoint: None,
            seed_wallets: BTreeSet::new(),
            applied: AppliedBlocks::default(),
            pending_cut: None,
            pin: None,
            open_check: None,
            unplaced: None,
            seen: None,
        })
    }

    /// The manager following `chain`'s subscriber, whose refused wallet rewind trips its
    /// latch (PLAN-r1 §2.5), and posting its Reanchor; `None` leaves its chain input off.
    pub(crate) fn with_chain(
        mut self,
        chain: Option<(ChainSub, Arc<SpvFailStop>, BirthReanchor)>,
    ) -> Self {
        if let Some((sub, fail, reanchor)) = chain {
            (self.chain, self.fail, self.reanchor) = (Some(sub), Some(fail), Some(reanchor));
        }
        self
    }

    /// PLAN-r0 §2.5's filters row: a notice whose chain leaves the frontier, or a `Reorg`,
    /// rewinds this manager to the fork, and each wallet owed it (the seed's, or a `Reorg`'s own
    /// fork: each placed wallet not shown on its chain). In the open check's generation, the first
    /// notice or a keeping notice rewinds them to the fork of a wallet whose own locator left
    /// the chain below its checkpoint. A `Resync` with no frontier starts again from its
    /// locator; in the open check's generation it owes the wallets the forks a keeping notice owes.
    /// A wallet added since is placed first, on the previous pin, or the first notice's.
    pub(super) async fn on_chain_item(
        &mut self,
        item: SubItem,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let notice_fork = match &item {
            SubItem::Notice(ChainNotice::Reorg {
                fork,
                ..
            }) if self.pin.is_some() => Some(fork.height),
            _ => None,
        };
        let Some((mut cut, pin)) = cut(&item, &mut self.frontier)? else {
            return Ok(vec![]);
        };
        self.place_added(Some(pin)).await?;
        // DEC-2639: the open rule places each wallet once the pin's tip reaches its synced height.
        if let (Some(check), Some(fail)) = (&self.open_check, &self.fail) {
            if ![self.pin.as_ref().map(|p| p.gen), *check.placed.lock()].contains(&Some(pin.gen)) {
                self.unplaced = Some((pin.gen, self.wallet.read().await.wallets_behind(u32::MAX)));
            }
            let ids = self.unplaced.iter().filter(|u| u.0 == pin.gen).flat_map(|u| u.1.clone());
            let skip = self.records_on_store(pin, ids).await;
            let reached = self.unplaced.as_mut().filter(|u| u.0 == pin.gen && !u.1.is_empty());
            if let Some((_, unplaced)) = reached {
                let placed =
                    check.rewind_wallets_placed(pin, &self.wallet, fail, &skip, false, |w, id| {
                        w.wallet_synced_height(id) <= pin.tip().height && unplaced.remove(id)
                    });
                placed.await.map_err(|e| SyncError::InvalidState(e.to_string()))?;
            }
        }
        // The frontier can move onto a branch no wallet committed on: for its fork a placed wallet
        // is owed its locator's fork unless that fork is its synced height: then this fork, not
        // below that height; or this fork when its locator can't be placed, or is on the
        // chain below blocks it applied, and it applied a block above it. A `Reorg`'s own fork
        // is owed to each placed wallet unless its locator block is on the chain and none of the
        // records the store holds left it; not at the first notice: none committed before it.
        let mut placed = Vec::new();
        if let Cut::At(fork) = cut {
            if notice_fork != Some(fork) {
                self.pending_cut.get_or_insert_with(PendingCut::default).keep_through(fork, None);
                placed = self.locators_fork(pin, fork).await?;
            }
            if let Some(at) = notice_fork {
                placed.extend(self.owed_unless_on_chain(pin, at).await?);
            }
            cut = Cut::Keep;
        }
        // The first notice, a keeping one or an `Unplaced` one can hide a departure: in the open
        // check's generation, a wallet is owed its locator's fork below its checkpoint, or its
        // records' fork, and no frontier fork. Each such fork is owed to its wallet alone: another
        // wallet's floor is checked only against that wallet's own debts.
        let open = self.open_check.as_ref().is_some_and(|c| *c.placed.lock() == Some(pin.gen));
        let keeps = notice_fork.is_none() && matches!(cut, Cut::Keep | Cut::Unplaced);
        if (keeps || self.pin.is_none()) && placed.is_empty() && open {
            placed = self.locators_fork(pin, u32::MAX).await?;
            placed.retain(|((id, _), _)| !self.unplaced.as_ref().is_some_and(|u| u.1.contains(id)));
        }
        self.owe_placed_forks(placed);
        if self.pin.as_ref().is_some_and(|previous| previous.gen != pin.gen) {
            self.applied.lock().await.clear();
            self.scan_checkpoint = None;
        }
        self.pin = Some(pin.clone());
        if self.frontier.is_none() {
            if let Some((fork, _)) = self.seed_fork()? {
                cut = Cut::At(match cut {
                    Cut::At(at) => at.min(fork),
                    _ => fork,
                });
            }
        }
        self.apply_cut(cut, pin, network).await
    }

    /// DEC-2683: the open rule places a wallet added since the last notice or tick on the chain it
    /// was added under, the last notice's, once its tip reaches it; before the first notice, since
    /// the open check, on the first notice's chain in the open check's generation. A pin found
    /// retired trips nothing: the wallets it took go back to `unplaced`, kept from the rescan; the
    /// `Generation` notice takes them back into it, to be placed once a notice's tip reaches them.
    /// An added wallet's record that header storage still has at its height has not left the
    /// chain: the store can be newer than the pin.
    pub(super) async fn place_added(&mut self, notice: Option<&PinnedChain>) -> SyncResult<()> {
        let (Some(check), Some(fail)) = (&self.open_check, &self.fail) else {
            return Ok(());
        };
        let Some(pin) = self.pin.as_ref().or(notice) else {
            return Ok(());
        };
        let wallet = self.wallet.read().await;
        let ids = wallet.wallets_behind(u32::MAX).into_iter();
        let ids: BTreeSet<_> = ids.map(|id| (id, wallet.wallet_removals(&id))).collect();
        drop(wallet);
        let seed = || check.wallets.lock().clone().unwrap_or_else(|| ids.clone());
        let added = &ids - self.seen.get_or_insert_with(seed);
        self.seen = Some(ids);
        if added.is_empty() || self.pin.is_none() && *check.placed.lock() != Some(pin.gen) {
            return Ok(());
        }
        let ids = added.iter().map(|e| e.0).chain(self.unplaced.iter().flat_map(|u| u.1.clone()));
        let skip = self.records_on_store(pin, ids).await;
        let unplaced = &mut self.unplaced.get_or_insert_with(|| (pin.gen, BTreeSet::new())).1;
        unplaced.extend(added.iter().map(|(id, _)| id));
        let kept = unplaced.clone();
        let placed = check.rewind_wallets_placed(pin, &self.wallet, fail, &skip, false, |w, id| {
            w.wallet_synced_height(id) <= pin.tip().height && unplaced.remove(id)
        });
        if !placed.await.map_err(|e| SyncError::InvalidState(e.to_string()))? {
            *unplaced = kept;
        }
        Ok(())
    }

    /// Whether the last placement read `id` under its removal count now.
    pub(super) fn known(&self, wallet: &W, id: &WalletId) -> bool {
        self.seen.as_ref().is_none_or(|seen| seen.contains(&(*id, wallet.wallet_removals(id))))
    }

    async fn apply_cut(
        &mut self,
        cut: Cut,
        pin: &PinnedChain,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if cut == Cut::Unplaced {
            self.pending_cut.get_or_insert_with(PendingCut::default).needs_locator = true;
        }
        if let Cut::At(fork) = cut {
            self.owe_wallet_fork(fork);
        }
        if let Some(seed) = self.pending_cut.as_ref().and_then(|p| p.wallet) {
            let mut owed = self.owed_unless_on_chain(pin, seed).await?;
            owed.retain(|(e, _)| self.seed_wallets.contains(e));
            self.pending_cut.iter_mut().for_each(|p| p.wallet = None);
            self.owe_placed_forks(owed);
        }
        let unplaced = |id: &WalletId| self.unplaced.as_ref().is_some_and(|u| u.1.contains(id));
        let mut entries = self.applied.lock().await;
        let wallet = self.wallet.read().await;
        entries.retain(|e| wallet.wallet_removals(&e.2) == e.3);
        let applied: Vec<_> = entries.iter().filter(|e| !unplaced(&e.2)).copied().collect();
        drop((wallet, entries));
        let mut departed = Vec::new();
        for (height, hash, id, removals) in applied {
            let fork = self.departed_fork(pin, height, hash).await?;
            departed.extend(fork.map(|fork| ((id, removals), fork)));
        }
        self.owe_placed_forks(departed);
        let Some(pending) = &mut self.pending_cut else {
            return Ok(vec![]);
        };
        if let Some((_, unplaced)) = self.unplaced.as_ref().filter(|u| !u.1.is_empty()) {
            let wallet = self.wallet.read().await;
            let ids = wallet.wallets_behind(u32::MAX).into_iter();
            let ids = ids.map(|id| (id, wallet.wallet_removals(&id)));
            let placed = std::mem::take(&mut pending.placed);
            let owed = |id| placed.get(&id).map(|f| (id, *f));
            let ids = ids.chain(placed.keys().copied()).filter(|id| !unplaced.contains(&id.0));
            pending.placed = ids.filter_map(owed).collect();
        }
        if pending.needs_locator {
            let locator = self.filter_storage.read().await.locator().await?;
            if let Some((hash, height)) = locator {
                let fork = locator_fork(pin, &hash)?;
                pending.keep_through(fork.unwrap_or(height), fork.is_none().then_some(hash));
            }
            pending.needs_locator = false;
        }
        let (keep, restore, placed) = (pending.keep, pending.restore, pending.placed.clone());
        self.rewind(keep, placed, restore, pin, network).await
    }

    /// An older pin can fork from a block that is still active in header storage.
    async fn departed_fork(
        &self,
        pin: &PinnedChain,
        height: u32,
        hash: dashcore::BlockHash,
    ) -> SyncResult<Option<u32>> {
        if let Departure::Forks(fork) = pin.fork_below(&hash.to_byte_array().into())? {
            if self.header_storage.read().await.get_header_height_by_hash(&hash).await?
                != Some(height)
            {
                return Ok(Some(fork));
            }
        }
        Ok(None)
    }

    /// The records of `ids` up to `pin`'s tip, and each one's locator top at its synced height,
    /// that `pin` forks and header storage has at that height: one meaning for both kinds. A
    /// record's read error ends the records there; a top's leaves out only that top.
    async fn records_on_store(
        &self,
        pin: &PinnedChain,
        ids: impl Iterator<Item = WalletId>,
    ) -> BTreeSet<(u32, BlockHash)> {
        let wallet = self.wallet.read().await;
        let ids: Vec<_> = ids.collect();
        let records: Vec<_> = ids.iter().flat_map(|id| wallet.wallet_block_records(id)).collect();
        let top = |id: &WalletId| {
            Some((wallet.wallet_synced_height(id), *wallet.wallet_synced_locator(id)?.first()?))
        };
        let tops: Vec<_> = ids.iter().filter_map(top).collect();
        drop(wallet);
        let mut skip = BTreeSet::new();
        for (height, hash) in records.into_iter().filter(|e| e.0 <= pin.tip().height) {
            let departure = pin.fork_below(&hash.to_byte_array().into());
            if let Ok(Departure::OnChain | Departure::Unknown) = departure {
                continue;
            }
            match self.departed_fork(pin, height, hash).await {
                Ok(None) => _ = skip.insert((height, hash)),
                Ok(Some(_)) => {}
                Err(_) => break,
            }
        }
        for (height, hash) in tops {
            let Ok(Departure::Forks(_)) = pin.fork_below(&hash.to_byte_array().into()) else {
                continue;
            };
            let header = self.header_storage.read().await;
            if header.get_header_height_by_hash(&hash).await.is_ok_and(|at| at == Some(height)) {
                skip.insert((height, hash));
            }
        }
        skip
    }

    fn seed_fork(&mut self) -> SyncResult<Option<(u32, dashcore::BlockHash)>> {
        let (Some(pin), Some((height, hash))) = (&self.pin, self.scan_checkpoint) else {
            return Ok(None);
        };
        // A wallet truncate can leave the locator above its new synced height: the seed is the
        // locator block's ancestor at that height, on the locator block's own branch.
        let Some(block) = pin.ancestor_hash(&hash.to_byte_array().into(), height)? else {
            self.scan_checkpoint = None;
            return Ok(None);
        };
        let hash = block_hash_from_base(&block);
        self.scan_checkpoint = Some((height, hash));
        Ok(match pin.fork_below(&block)? {
            Departure::Forks(fork) if fork < height => Some((fork, hash)),
            _ => None,
        })
    }

    /// The owed (wallet, fork) pairs: the fork on `pin` of each wallet's locator at its applied
    /// height, or of the locator block itself when the wallet is past it; else `frontier`, not
    /// below an on-chain locator block, if it applied a block above it: a wallet that has applied
    /// nothing is not owed it. A placed fork at the wallet's synced height is only the fallback's
    /// floor: a wallet rewound to it keeps its locator until its next commit. A keeping notice
    /// passes `u32::MAX`, which no fork reaches: a placed fork is owed only below the wallet's
    /// synced height, and the fallback owes nothing, but a lower [`WalletOpenCheck::records_fork`]
    /// outside [`Self::records_on_store`]'s set is; a locator top in that set is on the chain.
    async fn locators_fork(
        &self,
        pin: &PinnedChain,
        frontier: u32,
    ) -> SyncResult<Vec<((WalletId, u64), u32)>> {
        let ids = self.wallet.read().await.wallets_behind(u32::MAX);
        let skip = self.records_on_store(pin, ids.into_iter()).await;
        let wallet = self.wallet.read().await;
        let mut owed = Vec::new();
        for id in wallet.wallets_behind(u32::MAX).into_iter().filter(|id| self.known(&wallet, id)) {
            let applied = wallet.wallet_applied_height(&id);
            let first = wallet.wallet_synced_locator(&id).and_then(|l| l.first().copied());
            let synced = wallet.wallet_synced_height(&id);
            let stored = first.is_some_and(|h| skip.contains(&(synced, h)));
            let first: Option<dash_primitives::BlockHash> = first.map(|h| h.to_byte_array().into());
            let ancestor = first.map(|h| pin.ancestor_hash(&h, applied)).transpose()?.flatten();
            let past = first.filter(|_| ancestor.is_none());
            let placed = ancestor.or(past).map(|b| pin.fork_below(&b)).transpose()?;
            let placed = placed.filter(|_| !stored).or(stored.then_some(Departure::OnChain));
            let fork = match placed {
                Some(Departure::OnChain) if past.is_none() => None,
                Some(Departure::Forks(at)) if at < synced || frontier < u32::MAX && at > synced => {
                    Some(at)
                }
                _ => {
                    let block = past.map(|l| pin.lookup(&l)).transpose()?.flatten();
                    let kept = block.map(|b| pin.entry(b)).transpose()?.map_or(0, |e| e.height);
                    let forked = matches!(placed, Some(Departure::Forks(_))).then_some(synced);
                    let kept = forked.unwrap_or(kept);
                    let above = |at: &u32| *at < applied && wallet.wallet_applied_blocks(&id);
                    Some(frontier).filter(above).map(|at| at.max(kept))
                }
            };
            let left = WalletOpenCheck::records_fork(pin, &*wallet, &id, &skip)?;
            let left = match left.filter(|_| frontier == u32::MAX) {
                Some((height, hash, _)) => self.departed_fork(pin, height, hash).await?,
                None => None,
            };
            let removals = wallet.wallet_removals(&id);
            owed.extend(fork.into_iter().chain(left).min().map(|fork| ((id, removals), fork)));
        }
        Ok(owed)
    }

    /// `fork`, kept by the filters, owed to each placed wallet unless its locator block is on
    /// `pin`'s chain and none of the records the store holds at or below its tip left it. A record
    /// or locator top header storage has at its height has not left: [`Self::records_on_store`].
    async fn owed_unless_on_chain(
        &mut self,
        pin: &PinnedChain,
        fork: u32,
    ) -> SyncResult<Vec<((WalletId, u64), u32)>> {
        self.pending_cut.get_or_insert_with(PendingCut::default).keep_through(fork, None);
        let ids = self.wallet.read().await.wallets_behind(u32::MAX);
        let skip = self.records_on_store(pin, ids.into_iter()).await;
        let wallet = self.wallet.read().await;
        let mut owed = Vec::new();
        for id in wallet.wallets_behind(u32::MAX) {
            let top = wallet.wallet_synced_locator(&id).and_then(|l| l.first().copied());
            let kept = top.is_some_and(|h| skip.contains(&(wallet.wallet_synced_height(&id), h)));
            let top = top.map(|h| pin.fork_below(&h.to_byte_array().into())).transpose()?;
            let left = WalletOpenCheck::records_fork(pin, &*wallet, &id, &skip)?;
            let unplaced = self.unplaced.as_ref().is_some_and(|u| u.1.contains(&id));
            if !unplaced && (!kept && !matches!(top, Some(Departure::OnChain)) || left.is_some()) {
                owed.push(((id, wallet.wallet_removals(&id)), fork));
            }
        }
        Ok(owed)
    }

    fn owe_wallet_fork(&mut self, fork: u32) {
        let pending = self.pending_cut.get_or_insert_with(PendingCut::default);
        pending.keep_through(fork, None);
        pending.wallet = Some(pending.wallet.map_or(fork, |owed| owed.min(fork)));
    }

    /// Owes each wallet its own fork, and the filters the lowest.
    fn owe_placed_forks(&mut self, placed: Vec<((WalletId, u64), u32)>) {
        for (id, fork) in placed {
            let pending = self.pending_cut.get_or_insert_with(PendingCut::default);
            pending.keep_through(fork, None);
            pending.placed.entry(id).and_modify(|owed| *owed = (*owed).min(fork)).or_insert(fork);
        }
    }

    /// The manager follows the chain: [`Self::with_chain`] set its latch with its subscriber,
    /// which [`SyncManager::run`] takes.
    pub(crate) fn follows_chain(&self) -> bool {
        self.fail.is_some()
    }

    /// How a commit of a batch ending at `end`, whose block there is `matched`, advances each
    /// wallet: by height alone without a chain; else with the locator of the pinned chain's
    /// block at `end`, and not at all while the pin holds another block there.
    fn checkpoint(&self, end: u32, matched: Option<dashcore::BlockHash>) -> SyncResult<Checkpoint> {
        if !self.follows_chain() {
            return Ok(Checkpoint::Height);
        }
        if self.pending_cut.is_some() {
            return Ok(Checkpoint::Hold);
        }
        let (Some(pin), Some(matched)) = (&self.pin, matched) else {
            return Ok(Checkpoint::Hold);
        };
        Ok(match checkpoint_locator(pin, end, &matched)? {
            Some(locator) => Checkpoint::Locator(locator),
            None => Checkpoint::Hold,
        })
    }

    /// The fail-stop latch has tripped: the manager stores and asks for nothing more.
    pub(super) fn stopped(&self) -> bool {
        self.fail.as_ref().is_some_and(|f| f.is_tripped())
    }

    /// Trips the fail-stop latch for `why`, or logs it without one.
    pub(super) fn fail_stop(&mut self, why: String) {
        self.requests.reset();
        match &self.fail {
            Some(fail) => fail.trip(why),
            None => tracing::error!("{why}"),
        }
    }

    /// Rewinds the filters to `keep` and the wallets to their forks in one batch, then restarts
    /// the scan.
    async fn rewind(
        &mut self,
        keep: Option<u32>,
        placed: BTreeMap<(WalletId, u64), u32>,
        restore: Option<dashcore::BlockHash>,
        pin: &PinnedChain,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if self.stopped() {
            return Ok(vec![]);
        }
        if let Some(keep) = keep {
            self.filter_storage.write().await.truncate_above(keep).await?;
        }
        // Filter headers above a shorter new branch are the old branch's, truncated next.
        let headers = self.filter_header_storage.read().await.get_filter_tip_height().await?;
        let block_tip = self.header_storage.read().await.get_tip_height().await;
        let headers = headers.map(|tip| block_tip.map_or(tip, |block_tip| tip.min(block_tip)));
        if !placed.is_empty() {
            let mut applied = self.applied.clone().lock_owned().await;
            let mut wallets = self.wallet.clone().write_owned().await;
            let kept = placed.into_iter().filter(|e| wallets.wallet_removals(&e.0 .0) == e.0 .1);
            let placed: BTreeMap<_, _> = kept.map(|((id, _), fork)| (id, fork)).collect();
            let lowest = placed.values().copied().min();
            let refused = lowest.map(|_| wallets.rewind_wallets_above(None, &placed));
            if let (Some(lowest), Some(Err(e))) = (lowest, refused) {
                self.fail_stop(format!("the wallets refused the reorg to {lowest}: {e}"));
                return Ok(vec![]);
            }
            self.scan_checkpoint = None;
            // A wallet paid a fork below an applied block was truncated below it: its entry goes.
            // A wallet not paid below the block keeps its entry.
            applied.retain(|(height, _, id, _)| placed.get(id).is_none_or(|fork| height <= fork));
            if let Some(pending) = &mut self.pending_cut {
                pending.placed = BTreeMap::new();
            }
        }
        self.reset_for_rescan();
        self.progress.rewind(keep, headers.unwrap_or(0));
        let synced = self.wallet.read().await.synced_height();
        if synced < self.progress.committed_height() {
            self.progress.update_committed_height(synced);
        }
        let events = match self.state() {
            SyncState::Syncing | SyncState::Synced => self.start_download(network).await?,
            _ => vec![],
        };
        let tip = {
            let filters = self.filter_storage.read().await;
            match filters.filter_start_height().await {
                Some(_) => Some(filters.filter_tip_height().await?),
                None => None,
            }
        };
        self.frontier = match tip {
            Some(tip) => {
                let height = keep.map_or(tip, |keep| tip.min(keep));
                frontier_at(pin, height)?.or_else(|| restore.filter(|_| keep == Some(height)))
            }
            None => None,
        };
        // The restart may have discovered a further fork in its wallet seed.
        self.pending_cut.take_if(|cut| cut.wallet.is_none() && cut.placed.is_empty());
        Ok(events)
    }

    pub(super) async fn rewind_pending_cut(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Option<Vec<SyncEvent>>> {
        match (&self.pending_cut, &self.pin) {
            (Some(_), Some(pin)) => {
                self.apply_cut(Cut::Keep, &pin.clone(), network).await.map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Whether filters stored up to `end`, whose block there is `end_hash`, extend the frontier:
    /// the stored header chain holds both, the frontier below `end`, so the batch descends from
    /// it. A frontier that left that chain, or a batch off it, leaves the frontier where it is,
    /// and an off-chain batch records a cut for the next notice or tick.
    async fn extends_frontier(
        &mut self,
        end: u32,
        end_hash: Option<dashcore::BlockHash>,
    ) -> SyncResult<bool> {
        if !self.follows_chain() {
            return Ok(true);
        }
        let Some(end_hash) = end_hash else {
            return Ok(false);
        };
        let headers = self.header_storage.read().await;
        let tip = headers.get_header_height_by_hash(&end_hash).await?;
        let frontier = self.frontier.or(self.scan_checkpoint.map(|(_, hash)| hash));
        let at = match frontier {
            Some(frontier) => headers.get_header_height_by_hash(&frontier).await?,
            None => Some(self.next_batch_to_store.saturating_sub(1)),
        };
        if tip != Some(end) {
            let keep = if self.frontier.is_none() {
                Some(self.next_batch_to_store.saturating_sub(1))
            } else {
                at
            };
            if let Some(keep) = keep {
                self.pending_cut
                    .get_or_insert_with(PendingCut::default)
                    .keep_through(keep, self.frontier);
            }
            return Ok(false);
        }
        Ok(self.pending_cut.is_none() && (frontier.is_none() || at.is_some_and(|at| at < end)))
    }

    /// Lowers the anchor at `anchor` for wallets whose earliest birth, `birth`, is below it, and
    /// rewinds those that had synced past it. `None`, and the caller scans from the anchor, when
    /// it can't be lowered or no scan would reach below it. Else the events to return: one
    /// `Reanchored`, after which the new generation's `Resync` restarts the scan, or none when
    /// the client is stopping.
    ///
    /// The wallets are rewound first: one whose gap is not scanned yet must be synced below its
    /// birth whenever the store holds the lower anchor, or a restart would find no gap. One that
    /// refuses keeps its gap, with a warning, and does not stop the lowering for the others.
    ///
    /// A birth of 0 lowers only to the network's sync floor. Without one it asks for nothing, and
    /// the lowest birth above 0 is asked for instead.
    async fn lower_anchor(
        &mut self,
        mut birth: u32,
        anchor: u32,
    ) -> SyncResult<Option<Vec<SyncEvent>>> {
        let Some(reanchor) = self.reanchor.clone() else {
            return Ok(None);
        };
        let mut lowers = reanchor.lowers(birth).await;
        if birth == 0 && matches!(lowers, Ok(false)) {
            let known = lowest_known_birth(&*self.wallet.read().await);
            if let Some(known) = known.filter(|known| *known < anchor) {
                birth = known;
                lowers = reanchor.lowers(birth).await;
            }
        }
        match lowers {
            Ok(true) if self.rewind_gaps(anchor).await => {}
            Ok(_) => return Ok(None),
            Err(e) if is_stop(&e) => return Ok(Some(vec![])),
            Err(e) => {
                return Err(SyncError::InvalidState(format!("asking for a lower anchor: {e}")))
            }
        }
        let (from_height, to_height) = match reanchor.reanchor(birth).await {
            ReanchorOutcome::Unchanged | ReanchorOutcome::Refused => return Ok(None),
            ReanchorOutcome::Lowered(from, to) | ReanchorOutcome::Ended(from, to) => (from, to),
            ReanchorOutcome::Failed(e) if is_stop(&e) => return Ok(Some(vec![])),
            ReanchorOutcome::Failed(e) => {
                return Err(SyncError::InvalidState(format!("lowering the anchor: {e}")))
            }
        };
        // The lowering cleared the filter store, including its locator.
        self.progress.update_stored_height(0);
        tracing::warn!("Anchor lowered for a wallet's birth {birth}: {from_height} to {to_height}");
        self.set_state(SyncState::WaitForEvents);
        Ok(Some(vec![SyncEvent::Reanchored {
            from_height,
            to_height,
        }]))
    }

    /// Rewinds to its birth each wallet born below `anchor` that has synced to the block below it
    /// or past that, so that its scan covers what no scan has. Whether a wallet's scan now starts
    /// below `anchor`.
    async fn rewind_gaps(&mut self, anchor: u32) -> bool {
        let below = |synced: u32| synced == 0 || synced + 1 < anchor;
        let wallet = Arc::clone(&self.wallet);
        let mut wallet = wallet.write().await;
        for id in wallet.wallets_behind(u32::MAX) {
            let Some(birth) = wallet.wallet_birth_height(&id).filter(|birth| *birth < anchor)
            else {
                continue;
            };
            if below(wallet.wallet_synced_height(&id)) {
                continue;
            }
            if let Err(e) =
                wallet.rewind_wallet_above(&id, birth.saturating_sub(1), RewindKind::Open)
            {
                tracing::warn!("A wallet born at {birth}, below the anchor, was not rewound: {e}");
                self.warn_of_gap(birth, anchor);
            }
        }
        below(wallet.synced_height())
    }

    /// Warns once of the range between a wallet's birth and the anchor above it. Beyond the funds
    /// in it, BIP44 discovery is sequential, so usage hidden down there also stops the gap-limit
    /// window from advancing and can mask later addresses.
    fn warn_of_gap(&mut self, birth: u32, anchor: u32) {
        if self.warned.insert((birth, anchor)) {
            tracing::warn!(
                "Chain anchored at height {anchor} but wallet birth height is {birth}: heights \
                 {birth}..{} will never be scanned, so funds and address usage in that range stay \
                 invisible",
                anchor.saturating_sub(1)
            );
        }
    }

    /// Returns true if there is no in-flight processing state.
    ///
    /// `pub(super)` so the resume decision in `start_sync` can be taken on the
    /// same predicate `start_download` asserts. Checking a subset there is how
    /// a disconnect/reconnect cycle used to reach that assert.
    pub(super) fn is_idle(&self) -> bool {
        self.active_batches.is_empty()
            && self.tracker.is_empty()
            && self.pending_batches.is_empty()
            && self.filter_pipeline.is_idle()
    }

    /// Drop all in-flight processing state so a fresh scan can begin from a
    /// rolled-back `committed_height`. Used by the wallet-rescan trigger in
    /// `tick` when a wallet's `synced_height` falls below the manager's
    /// current scan progress. Distinct from `on_disconnect`, which keeps
    /// in-progress work intact.
    pub(super) fn reset_for_rescan(&mut self) {
        self.active_batches.clear();
        self.tracker.clear();
        self.scan += 1;
        self.pending_batches.clear();
        self.requests.reset();
        self.senders.clear();
        self.refused.clear();
        self.filter_pipeline = FiltersPipeline::new();
    }

    async fn load_filters(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> SyncResult<HashMap<FilterMatchKey, BlockFilter>> {
        let loaded_filters =
            self.filter_storage.read().await.load_filters(start_height..end_height + 1).await?;

        let raw = self.header_storage.read().await.load_raw(start_height..end_height + 1).await?;
        let loaded_headers = raw.check().await?;

        let mut filters = HashMap::new();
        for (idx, (filter_data, header)) in
            loaded_filters.iter().zip(loaded_headers.iter()).enumerate()
        {
            let height = start_height + idx as u32;
            let key = FilterMatchKey::new(height, *header.hash());
            let filter = BlockFilter::new(filter_data);
            filters.insert(key, filter);
        }
        Ok(filters)
    }

    /// Initialize the filter download state and begin downloading from the current position.
    pub(super) async fn start_download(
        &mut self,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        debug_assert!(self.is_idle(), "manager should have no in-flight state on start");

        self.requests.reset();
        self.senders.clear();
        self.refused.clear();

        // Coverage certified before this process is certified maturity too, so
        // lift each wallet's clock to its own checkpoint. A boot that is already
        // at the tip commits no batch, and nothing else would move it
        // (dashpay/rust-dashcore#995).
        {
            let mut wallet = self.wallet.write().await;
            // Every wallet the manager holds: none can sit at `u32::MAX`.
            for wallet_id in wallet.wallets_behind(u32::MAX) {
                let synced = wallet.wallet_synced_height(&wallet_id);
                if synced > 0 {
                    wallet.update_wallet_last_processed_height(&wallet_id, synced);
                }
            }
        }

        // Use synced_height for restart recovery instead of
        // last_processed_height, which advances per-block and may exceed committed scan progress.
        let (wallet_birth_height, mut wallet_committed_height) = {
            let wallet = self.wallet.read().await;
            (wallet.earliest_required_height().await, wallet.synced_height())
        };

        // Get the stored filters range. `stored_filters_tip` is a tip
        // watermark only: storage is dense within `[stored_filters_start,
        // stored_filters_tip]` but holds nothing below the start.
        // `stored_filters_start` is `None` exactly when no filters are stored;
        // `filter_tip_height` collapses both "empty" and "only height 0
        // stored" to 0, so the start must drive the "is anything stored?"
        // decision.
        let (stored_filters_tip, stored_filters_start) = {
            let filter_storage = self.filter_storage.read().await;
            (filter_storage.filter_tip_height().await?, filter_storage.filter_start_height().await)
        };

        // The chain's anchor: the lowest active header, above the anchor's context records.
        // No scan reaches below it, as the warning below says, until a Reanchor lowers it.
        let header_start_height =
            self.header_storage.read().await.get_start_height().await.unwrap_or(0);
        let gap = header_start_height > wallet_birth_height;
        if gap {
            let lowered = self.lower_anchor(wallet_birth_height, header_start_height).await?;
            if let Some(events) = lowered {
                return Ok(events);
            }
            // A wallet may have been rewound.
            wallet_committed_height = self.wallet.read().await.synced_height();
        }

        // Calculate scan start (where we need to start processing)
        // Must be at least header_start_height for checkpoint-based sync
        let scan_start = if wallet_committed_height > 0 {
            wallet_birth_height.max(wallet_committed_height + 1)
        } else {
            wallet_birth_height
        }
        .max(header_start_height);

        if gap {
            self.warn_of_gap(wallet_birth_height, header_start_height);
        }

        // The stored range is only usable for this scan when it actually
        // reaches down to `scan_start`. When headers previously synced from a
        // checkpoint above the wallet's birth height, only tip-region filters
        // exist: treating the tip watermark as contiguous coverage from
        // `scan_start` would preload never-populated segments (debug abort /
        // sentinel filter data in release builds). Gate purely on the stored
        // start so a genesis-only store (start = tip = 0) is recognized as
        // covering a scan from 0 rather than being misread as empty.
        let stored_covers_scan = stored_filters_start.is_some_and(|start| start <= scan_start);

        // Stored filters that don't reach down to `scan_start` cannot seed
        // this scan, and resuming the download from their tip would leave a
        // permanent hole below them that the in-order store loop can never
        // fill. Drop them and re-download from `scan_start`, exactly as if no
        // filters were stored, keeping storage dense within its stored range.
        // `is_some()` (not `tip > 0`) so this covers a lone above-scan filter
        // stored at height 0, though that cannot arise while the start is also
        // above `scan_start`.
        if stored_filters_start.is_some() && !stored_covers_scan {
            tracing::warn!(
                "Stored filters {:?}..={} do not reach scan start {}; discarding them and re-downloading",
                stored_filters_start,
                stored_filters_tip,
                scan_start
            );
            self.filter_storage.write().await.clear_filters().await?;
            if self.follows_chain() && self.pending_cut.is_none() {
                self.frontier = None;
            }
            self.progress.update_stored_height(0);
        }

        // Determine download start (where we need to download from)
        // Must be at least header_start_height for checkpoint-based sync
        let download_start = if stored_covers_scan {
            (stored_filters_tip + 1).max(header_start_height)
        } else {
            scan_start
        };

        // Also wait until the filter headers reach below the filters we are about to download.
        let filter_header_start =
            self.filter_header_storage.read().await.get_filter_start_height().await;
        if filter_header_start.is_some_and(|start| start > download_start.saturating_sub(1)) {
            self.set_state(SyncState::WaitForEvents);
            return Ok(vec![]);
        }

        if self.follows_chain() {
            self.scan_checkpoint = None;
            let previous = scan_start.saturating_sub(1);
            let previous_stored = stored_filters_start
                .is_some_and(|start| (start..=stored_filters_tip).contains(&previous));
            if !previous_stored && (self.frontier.is_none() || !stored_covers_scan) {
                let wallet = self.wallet.read().await;
                let behind = wallet.wallets_behind(scan_start).into_iter();
                let behind = behind.filter(|id| self.known(&wallet, id));
                self.seed_wallets = behind.map(|id| (id, wallet.wallet_removals(&id))).collect();
                self.scan_checkpoint = wallet
                    .wallets_behind(scan_start)
                    .into_iter()
                    .filter(|id| self.known(&wallet, id))
                    .filter(|id| wallet.wallet_synced_height(id).checked_add(1) == Some(scan_start))
                    .find_map(|id| Some((previous, *wallet.wallet_synced_locator(&id)?.first()?)));
            }
            if let Some((fork, hash)) = self.seed_fork()? {
                let active =
                    self.header_storage.read().await.get_header_height_by_hash(&hash).await?;
                if active.is_none() {
                    self.owe_wallet_fork(fork);
                }
            }
        }

        // Anchor the scan and store frontiers even when we return early below.
        // A wallet that boots already synced takes the early return, and a
        // later new block would otherwise create a lookahead batch from a
        // stale `processing_height` of 0 and wedge the in-order store loop on
        // a `next_batch_to_store` of 0.
        self.processing_height = scan_start;
        self.next_batch_to_store = download_start;

        // Check if already at target (nothing to download)
        if scan_start > self.progress.filter_header_tip_height() {
            // Park the idle pipeline at the download frontier so a later
            // `extend_target` from a new block queues from here instead of
            // re-requesting every filter from an uninitialized position.
            self.filter_pipeline.init(download_start, download_start.saturating_sub(1));
            // No wallet needs a block before the next one: each is at the tip or born after it. For
            // a wallet added since `new` the manager would otherwise wait here for that block, and
            // `tick` could not see the wallet go back.
            let tip = self.progress.filter_header_tip_height();
            if scan_start - 1 == tip && self.progress.committed_height() < tip {
                self.progress.update_committed_height(tip);
            }
            // Only emit FiltersSyncComplete if we've also reached the chain tip
            // This prevents premature sync complete while filter headers are still syncing
            if self.progress.committed_height() >= self.progress.target_height() {
                self.set_state(SyncState::Synced);
                tracing::info!("Filters already synced to {}", self.progress.target_height());
                return Ok(vec![SyncEvent::FiltersSyncComplete {
                    tip_height: self.progress.committed_height(),
                }]);
            }
            // Not enough filter headers yet to start scanning. Go back to waiting
            // so the next FilterHeadersStored event triggers start_download again
            // with proper batch processing initialization.
            self.set_state(SyncState::WaitForEvents);
            return Ok(vec![]);
        }

        tracing::info!(
            "Starting filter download (scan_start={}, download_start={}, stored_filters_tip={}, target={})",
            scan_start,
            download_start,
            stored_filters_tip,
            self.progress.filter_header_tip_height()
        );

        self.set_state(SyncState::Syncing);

        // Initialize download pipeline for remaining filters
        if download_start <= self.progress.filter_header_tip_height() {
            self.filter_pipeline.init(download_start, self.progress.filter_header_tip_height());
            self.filter_pipeline.send_pending(&mut self.requests, &self.header_storage).await?;
        } else {
            // No new filters to download, scanning stored filters only
            self.filter_pipeline.init(download_start, download_start.saturating_sub(1));
        }

        // Initialize the first processing batch
        let batch_end =
            (scan_start + BATCH_PROCESSING_SIZE - 1).min(self.progress.filter_header_tip_height());

        // Load any already-stored filters into the current batch, or create empty batch
        let filters = if stored_covers_scan && scan_start <= stored_filters_tip {
            let end_height = stored_filters_tip.min(batch_end);
            tracing::info!(
                "Loading stored filters {} to {} into current batch",
                scan_start,
                end_height
            );
            // Update stored_height to reflect stored filters are available
            self.progress.update_stored_height(stored_filters_tip);
            self.load_filters(scan_start, end_height).await?
        } else {
            HashMap::new()
        };

        let mut batch = FiltersBatch::new(scan_start, batch_end, filters);
        if stored_covers_scan && stored_filters_tip >= batch_end {
            batch.mark_verified();
        }
        self.active_batches.insert(scan_start, batch);
        self.progress.update_committed_height(scan_start.saturating_sub(1));

        // Only scan if all filters for the batch are already loaded
        if self.progress.stored_height() >= batch_end {
            self.scan_batch(scan_start).await
        } else {
            tracing::debug!(
                "Initial batch {}-{}: waiting for filters (stored_height={})",
                scan_start,
                batch_end,
                self.progress.stored_height()
            );
            Ok(vec![])
        }
    }

    /// Store completed filter batches to disk and do speculative matching.
    /// This is decoupled from block processing - we store and match as fast as possible.
    pub(super) async fn store_and_match_batches(&mut self) -> SyncResult<Vec<SyncEvent>> {
        // Collect newly completed batches from pipeline
        let completed = self.filter_pipeline.take_completed_batches();
        // Filter out batches that have already been stored (can happen with retries)
        for batch in completed {
            if batch.start_height() < self.next_batch_to_store {
                self.requests.cancel(&RequestKey::CFilters(batch.start_height()));
                self.senders.remove(&batch.start_height());
                tracing::debug!(
                    "Discarding duplicate batch {}-{} (already stored, next_batch_to_store={})",
                    batch.start_height(),
                    batch.end_height(),
                    self.next_batch_to_store
                );
                continue;
            }
            self.pending_batches.insert(batch);
        }

        let mut events = Vec::new();

        // Store batches in order (for filter verification chain)
        while let Some(batch) = self.pending_batches.first() {
            if batch.start_height() != self.next_batch_to_store {
                tracing::trace!(
                    "Waiting for batch {}, first pending is {} ({} pending)",
                    self.next_batch_to_store,
                    batch.start_height(),
                    self.pending_batches.len()
                );
                break;
            }

            let (start, end) = (batch.start_height(), batch.end_height());
            if !batch.verified() {
                let mut mismatch = None;
                match self.verify_and_store(batch, &mut mismatch).await {
                    Ok(Verified::Stored) => {
                        let senders = self.senders.get(&start);
                        for (block, (peer, refused)) in std::mem::take(&mut self.refused) {
                            let differs =
                                filter_hash(batch, &block).is_some_and(|hash| hash != refused);
                            let sender = senders.and_then(|senders| senders.get(&block));
                            if differs
                                && sender.is_some_and(|sender| *sender != peer)
                                && !self.refuted.contains(&peer)
                            {
                                self.refuted.push(peer);
                            }
                        }
                    }
                    Ok(Verified::Waits) => {
                        tracing::debug!("Filter batch {start}-{end} waits for its filter headers");
                        break;
                    }
                    // Kept for the next call, so the batches stored before it keep their events.
                    Err(e) if !events.is_empty() => {
                        tracing::warn!("Filter batch {start}-{end} not stored, retried next: {e}");
                        break;
                    }
                    Ok(Verified::Refused(e)) => {
                        self.drop_batch(start, end, mismatch);
                        tracing::warn!(
                            "Filter batch {start}-{end} dropped, asking for it again: {e}"
                        );
                        break;
                    }
                    Err(e) => {
                        self.drop_batch(start, end, None);
                        return Err(e);
                    }
                }

                events.push(SyncEvent::FiltersStored {
                    start_height: start,
                    end_height: end,
                });
            }

            self.requests.cancel(&RequestKey::CFilters(start));
            self.senders.remove(&start);
            let mut batch = self.pending_batches.pop_first().unwrap();

            tracing::debug!(
                "Storing filter batch {} to {} ({} filters)",
                batch.start_height(),
                batch.end_height(),
                batch.filters().len()
            );

            // === Load filters into all active batches that overlap ===
            for active_batch in self.active_batches.values_mut() {
                if batch.start_height() <= active_batch.end_height()
                    && batch.end_height() >= active_batch.start_height()
                {
                    // This batch overlaps with active batch, load into memory
                    let load_start = batch.start_height().max(active_batch.start_height());
                    let load_end = batch.end_height().min(active_batch.end_height());

                    let mut loaded_count = 0;
                    for (key, filter) in batch.filters_mut() {
                        if key.height() >= load_start && key.height() <= load_end {
                            active_batch.filters_mut().insert(key.clone(), filter.clone());
                            loaded_count += 1;
                        }
                    }
                    tracing::debug!(
                        "Loaded {} filters from batch {}-{} into active_batch {}-{} (active_batch now has {} filters)",
                        loaded_count,
                        batch.start_height(),
                        batch.end_height(),
                        active_batch.start_height(),
                        active_batch.end_height(),
                        active_batch.filters().len()
                    );
                }
            }

            self.progress.add_processed(batch.end_height() - batch.start_height() + 1);
            self.progress.update_stored_height(batch.end_height());
            let end = batch.filters().keys().find(|k| k.height() == batch.end_height());
            let end = end.map(|k| *k.hash());
            let extends = self.extends_frontier(batch.end_height(), end).await;
            self.next_batch_to_store = batch.end_height() + 1;
            match extends {
                Ok(true) => {
                    self.frontier = end.or(self.frontier);
                    if self.follows_chain() {
                        self.scan_checkpoint = None;
                    }
                }
                Ok(false) => {}
                Err(e) if !events.is_empty() => {
                    tracing::warn!(
                        "Filter batch {start} stored, its frontier left where it is: {e}"
                    );
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        // If we stored any batches, try to process the batch containing the current processing height.
        // This is called only when batches complete, not on every filter
        if !events.is_empty() {
            tracing::debug!(
                "Calling try_process_batch after storing batches (stored_height={}, target_height={})",
                self.progress.stored_height(),
                self.progress.target_height()
            );
            match self.try_process_batch().await {
                Ok(more) => events.extend(more),
                Err(e) => tracing::warn!("Stored filter batches processed at the next tick: {e}"),
            }
        }

        Ok(events)
    }

    /// Drops the pending batch `start..=end` and asks for it again, from another peer than the
    /// sender of its filter `mismatch`, who is remembered until the batch is stored.
    fn drop_batch(&mut self, start: u32, end: u32, mismatch: Option<BlockHash>) {
        let batch = self.pending_batches.pop_first();
        let key = RequestKey::CFilters(start);
        let senders = self.senders.remove(&start);
        let peer = mismatch.and_then(|hash| senders?.get(&hash).copied());
        if let (Some(batch), Some(block), Some(peer)) = (batch, mismatch, peer) {
            if let Some(hash) = filter_hash(&batch, &block) {
                self.refused.insert(block, (peer, hash));
            }
        }
        self.requests.cancel_live(&key);
        self.requests.retry_after_failure(key, peer);
        self.filter_pipeline.redeclare(start, end);
    }

    /// Verifies `batch` against the stored filter headers, then stores its filters.
    async fn verify_and_store(
        &self,
        batch: &FiltersBatch,
        mismatch: &mut Option<BlockHash>,
    ) -> SyncResult<Verified> {
        let (start, end) = (batch.start_height(), batch.end_height());
        // One read guard, so a truncate can't land between the tip and the headers.
        let filter_header_storage = self.filter_header_storage.read().await;
        if filter_header_storage.get_filter_tip_height().await?.is_none_or(|tip| tip < end) {
            return Ok(Verified::Waits);
        }
        let filter_headers = filter_header_storage.load_filter_headers(start..end + 1).await?;
        let prev_filter_header = get_prev_filter_header(&*filter_header_storage, start).await?;
        drop(filter_header_storage);

        let filter_headers_map: HashMap<u32, FilterHeader> = filter_headers
            .into_iter()
            .enumerate()
            .map(|(idx, header)| (start + idx as u32, header))
            .collect();

        let validator = FilterValidator::new();
        let validation_input = FilterValidationInput {
            filters: batch.filters(),
            expected_headers: &filter_headers_map,
            prev_filter_header,
        };
        if let Err(e) = validator.validate_at(validation_input, mismatch) {
            return Ok(Verified::Refused(e));
        }

        // Store the verified filters: one write per run of consecutive heights.
        let mut filters: Vec<(u32, &[u8])> = batch
            .filters()
            .iter()
            .map(|(key, filter)| (key.height(), filter.content.as_slice()))
            .collect();
        filters.sort_unstable_by_key(|&(height, _)| height);
        let mut filter_storage = self.filter_storage.write().await;
        for run in filters.chunk_by(|a, b| b.0 == a.0 + 1) {
            let rows = run.iter().map(|&(_, filter)| filter.to_vec()).collect();
            filter_storage.store_filters(run[0].0, rows).await?;
        }
        Ok(Verified::Stored)
    }

    /// Try to process batches - commit completed, scan ready, create lookahead.
    /// Returns events for blocks that need to be downloaded.
    pub(super) async fn try_process_batch(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        // Phase 1: Commit completed batches in order
        events.extend(self.try_commit_batches().await?);

        // Phase 2: Scan any ready batches where filters are available
        events.extend(self.scan_ready_batches().await?);

        // Phase 3: Commit newly scanned batches that are ready
        // (avoids a one-tick delay between scan and commit for small batches)
        events.extend(self.try_commit_batches().await?);

        // Phase 4: Create lookahead batches up to MAX_LOOKAHEAD_BATCHES
        events.extend(self.try_create_lookahead_batches().await?);

        // If no active batches and all filters downloaded, emit FiltersSyncComplete.
        // This handles both initial sync (Syncing → Synced transition) and incremental
        // updates (already Synced, signal BlocksManager that no more blocks are coming).
        if self.active_batches.is_empty()
            && matches!(self.state(), SyncState::Syncing | SyncState::Synced)
            && self.progress.committed_height() >= self.progress.filter_header_tip_height()
            && self.progress.committed_height() >= self.progress.target_height()
        {
            // Blocks applied after the last commit leave processed records that
            // no commit will prune.
            self.tracker.prune_at_or_below(self.progress.committed_height());

            if self.state() == SyncState::Syncing {
                self.set_state(SyncState::Synced);
            }
            tracing::info!("Filter sync complete at height {}", self.progress.committed_height());
            events.push(SyncEvent::FiltersSyncComplete {
                tip_height: self.progress.committed_height(),
            });
        }

        Ok(events)
    }

    /// Commit completed batches in order (lowest batch_start first).
    async fn try_commit_batches(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        // Read before the wallet write lock below. Lock order: wallet, then header
        // storage, then a store job (the blocks manager's apply-time chain check takes
        // them so); never header storage, then the wallet.
        let header_start = self.header_storage.read().await.get_start_height().await.unwrap_or(0);

        while let Some((&batch_start, batch)) = self.active_batches.first_key_value() {
            // Check if batch was scanned - can't commit until scanned
            if !batch.scanned() {
                break;
            }

            // Check if batch has pending blocks
            if batch.pending_blocks() > 0 {
                break;
            }

            // Rescan the deferred scripts first. They carry the pass that derived
            // them, and reconciliation would rescan them without it.
            events.extend(self.rescan_deferred(batch_start).await?);
            events.extend(self.reconcile_untested_scripts(batch_start).await?);
            if let Some(batch) = self.active_batches.get(&batch_start) {
                if batch.pending_blocks() > 0 {
                    // The rescans found blocks; converge before committing.
                    break;
                }
            }

            // Commit this batch. Advance per-wallet `synced_height` only for
            // wallets that were behind for this batch at scan time. Already-synced
            // wallets are never touched.
            let checkpoint = match self.active_batches.get(&batch_start) {
                Some(batch)
                    if self.pending_cut.is_some() || !batch.scanned_wallets().is_empty() =>
                {
                    let end = batch.end_height();
                    match self.checkpoint(end, batch.block_at(end))? {
                        // The batch stays and nothing moves: the next notice rewinds,
                        // dropping it, or moves the pin so a later pass commits it.
                        Checkpoint::Hold => break,
                        checkpoint => checkpoint,
                    }
                }
                // No wallet scanned this batch, so the per-wallet loop below never reads it.
                _ => Checkpoint::Hold,
            };
            let batch = self.active_batches.remove(&batch_start).unwrap();
            let end = batch.end_height();
            if end > self.progress.committed_height() {
                self.progress.update_committed_height(end);
                let scanned_wallets = batch.scanned_wallets().clone();
                if !scanned_wallets.is_empty() {
                    let mut wallet = self.wallet.write().await;
                    // The floor every scan starts at, as in `start_download` and `tick`.
                    // Read under the same guard that advances the checkpoints.
                    let scan_floor = wallet.earliest_required_height().await.max(header_start);
                    for (wallet_id, (scan_gen, scan_synced, scan_removals)) in &scanned_wallets {
                        // Generation guard: an account added after this batch
                        // was scanned means the scan never tested the new
                        // account's scripts, so the batch cannot certify
                        // coverage for the wallet's CURRENT account set — no
                        // matter where the account-add rewind left the
                        // checkpoint (below the batch, inside its range, or
                        // unmoved because it already sat at the birth floor).
                        // A rewind of `synced_height` bumps the generation too:
                        // the scan skipped the heights it reopened. The wallet
                        // stays behind and the tick rescan picks it up.
                        let rewound = wallet.wallet_synced_height(wallet_id) < *scan_synced;
                        let replaced = wallet.wallet_removals(wallet_id) != *scan_removals;
                        let regen = wallet.wallet_account_generation(wallet_id) != *scan_gen;
                        if rewound || replaced || regen {
                            continue;
                        }
                        // Contiguity guard: a batch extends a wallet's certified
                        // coverage only if the wallet was already certified up to
                        // the batch's start; a gap below the batch must be
                        // rescanned, not silently certified.
                        //
                        // Heights below `scan_floor` count as covered: no scan
                        // starts below it, so a wallet rewound under it could
                        // otherwise never be certified again.
                        // Heights below the wallet's birth are out of scope
                        // too: its scan starts there, though a reorg, or the
                        // open rule's placement after a lowered anchor, can
                        // cut the wallet below it.
                        let birth = wallet.wallet_birth_height(wallet_id).unwrap_or(0);
                        let effective_synced = wallet
                            .wallet_synced_height(wallet_id)
                            .max(scan_floor.max(birth).saturating_sub(1));
                        if effective_synced.saturating_add(1) >= batch_start {
                            match &checkpoint {
                                Checkpoint::Height => {
                                    wallet.update_wallet_synced_height(wallet_id, end)
                                }
                                Checkpoint::Locator(locator) => wallet
                                    .update_wallet_synced_checkpoint(
                                        wallet_id,
                                        end,
                                        locator.clone(),
                                    ),
                                Checkpoint::Hold => {
                                    unreachable!("a held commit stops before its batch is removed")
                                }
                            }
                            // A committed batch certifies the whole range for
                            // this wallet, so it is also the wallet's maturity
                            // clock: filters have no false negatives and every
                            // matched block below `end` is already applied
                            // (dashpay/rust-dashcore#995).
                            wallet.update_wallet_last_processed_height(wallet_id, end);
                        }
                    }
                }
            }
            // Drop processed-wallet records for the committed range. Below the
            // new committed_height a new wallet can only get here via the
            // `tick` rescan trigger, which already wipes the map via
            // `reset_for_rescan`, so older entries can never be consulted.
            self.tracker.prune_at_or_below(end);
            if self.follows_chain() {
                self.applied.lock().await.retain(|&(height, hash, _, _)| {
                    height > end
                        || !batch.filters().contains_key(&FilterMatchKey::new(height, hash))
                });
            }
            self.processing_height = end + 1;

            tracing::info!(
                "Committed batch {}-{}, committed_height now {}",
                batch.start_height(),
                batch.end_height(),
                self.progress.committed_height()
            );
        }

        Ok(events)
    }

    /// Scan any active batches where filters are available but not yet scanned.
    async fn scan_ready_batches(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        // Collect batch starts that need scanning
        let batch_starts: Vec<u32> = self
            .active_batches
            .iter()
            .filter(|(_, batch)| {
                !batch.scanned() && self.progress.stored_height() >= batch.end_height()
            })
            .map(|(&start, _)| start)
            .collect();

        for batch_start in batch_starts {
            events.extend(self.scan_batch(batch_start).await?);
        }

        Ok(events)
    }

    /// Create lookahead batches up to MAX_LOOKAHEAD_BATCHES.
    async fn try_create_lookahead_batches(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        while self.active_batches.len() < MAX_LOOKAHEAD_BATCHES {
            // Find where next batch should start
            let next_start = if let Some((&_, last_batch)) = self.active_batches.last_key_value() {
                last_batch.end_height() + 1
            } else {
                self.processing_height
            };

            // Check if we've reached the target
            if next_start > self.progress.filter_header_tip_height() {
                break;
            }

            let next_end = (next_start + BATCH_PROCESSING_SIZE - 1)
                .min(self.progress.filter_header_tip_height());

            tracing::info!(
                "Creating lookahead batch {}-{} (active_batches={})",
                next_start,
                next_end,
                self.active_batches.len()
            );

            // Load available filters into the new batch
            let available_end = self.progress.stored_height().min(next_end);
            let filters = if next_start <= available_end {
                self.load_filters(next_start, available_end).await?
            } else {
                HashMap::new()
            };

            let mut batch = FiltersBatch::new(next_start, next_end, filters);
            if self.progress.stored_height() >= next_end {
                batch.mark_verified();
            }
            self.active_batches.insert(next_start, batch);

            // Scan immediately if filters are available
            if self.progress.stored_height() >= next_end {
                events.extend(self.scan_batch(next_start).await?);
            }
        }

        Ok(events)
    }

    /// Re-test anything the wallet watches that this batch has never been
    /// matched against, before letting it commit. A script the wallet has
    /// dropped from `scan_script_pubkeys_for` is not re-tested.
    async fn reconcile_untested_scripts(&mut self, batch_start: u32) -> SyncResult<Vec<SyncEvent>> {
        let Some(batch) = self.active_batches.get(&batch_start) else {
            return Ok(vec![]);
        };
        let wallets: Vec<WalletId> = batch.scanned_wallets().keys().copied().collect();
        if wallets.is_empty() {
            return Ok(vec![]);
        }

        let mut untested: HashMap<WalletId, DerivedScripts> = HashMap::new();
        {
            let wallet = self.wallet.read().await;
            let Some(batch) = self.active_batches.get(&batch_start) else {
                return Ok(vec![]);
            };
            // Every wallet is passed on, even without untested scripts, because
            // `rescan_batch` also matches the filter elements the batch never saw.
            for wallet_id in &wallets {
                let monitored = wallet.scan_script_pubkeys_for(wallet_id);
                let missing: HashSet<ScriptBuf> =
                    batch.untested(wallet_id, &monitored).cloned().collect();
                let by_pass = untested.entry(*wallet_id).or_default();
                if !missing.is_empty() {
                    by_pass.insert(UNKNOWN_PASS, missing);
                }
            }
        }

        let missing_scripts: usize =
            untested.values().flat_map(BTreeMap::values).map(HashSet::len).sum();
        if missing_scripts > 0 {
            tracing::debug!(
                "Reconcile batch {}: {} script(s) the wallet watches had never been matched here",
                batch_start,
                missing_scripts,
            );
        }
        // Same accounting as any other newly derived script.
        self.rescan_batch(batch_start, &untested).await
    }

    /// Defer `new_scripts`, derived by `pass`, to every scanned batch that has not matched them yet,
    /// then rescan the lowest batch at once: the next commit waits on its blocks.
    /// The other batches are rescanned by [`Self::rescan_next_deferred`].
    pub(super) async fn defer_new_scripts(
        &mut self,
        new_scripts: &BTreeMap<WalletId, Vec<ScriptBuf>>,
        pass: u64,
    ) -> SyncResult<Vec<SyncEvent>> {
        if new_scripts.is_empty() {
            return Ok(vec![]);
        }
        for batch in self.active_batches.values_mut() {
            for (wallet_id, scripts) in new_scripts {
                batch.defer(*wallet_id, pass, scripts);
            }
        }
        let Some(&lowest) = self.active_batches.keys().next() else {
            return Ok(vec![]);
        };
        self.rescan_deferred(lowest).await
    }

    /// Rescan the lowest batch with deferred scripts. One batch per call keeps a
    /// tick short, so `BlockProcessed` events are not queued behind every batch.
    pub(super) async fn rescan_next_deferred(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let next = self.active_batches.iter().find(|(_, batch)| batch.has_deferred());
        match next.map(|(start, _)| *start) {
            Some(batch_start) => self.rescan_deferred(batch_start).await,
            None => Ok(vec![]),
        }
    }

    /// Match the scripts deferred for the batch at `batch_start` against it.
    async fn rescan_deferred(&mut self, batch_start: u32) -> SyncResult<Vec<SyncEvent>> {
        let Some(batch) = self.active_batches.get_mut(&batch_start) else {
            return Ok(vec![]);
        };
        let deferred = batch.take_deferred();
        self.rescan_batch(batch_start, &deferred).await
    }

    /// Rescan a specific batch for newly discovered scriptPubKeys, attributed
    /// per wallet so each new script is matched only against the filters
    /// relevant to its owning wallet.
    pub(super) async fn rescan_batch(
        &mut self,
        batch_start: u32,
        new_scripts: &HashMap<WalletId, DerivedScripts>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if new_scripts.is_empty() {
            return Ok(vec![]);
        }

        let Some(batch) = self.active_batches.get(&batch_start) else {
            return Ok(vec![]);
        };

        // Per-wallet `synced_height` snapshot so heights below the wallet's
        // own progress are skipped during the rescan, plus the filter elements
        // this batch was never matched against. A block that matches an older
        // element was already found when that element was matched.
        let mut synced_heights: HashMap<WalletId, u32> = HashMap::new();
        let mut filter_elements: HashMap<WalletId, Vec<Vec<u8>>> = HashMap::new();
        {
            let wallet = self.wallet.read().await;
            for id in new_scripts.keys() {
                synced_heights.insert(*id, wallet.wallet_synced_height(id));
                let elements = wallet.monitored_filter_elements_for(id);
                let untested: Vec<Vec<u8>> = batch.untested(id, &elements).cloned().collect();
                if !untested.is_empty() {
                    filter_elements.insert(*id, untested);
                }
            }
        }
        if filter_elements.is_empty() && new_scripts.values().all(BTreeMap::is_empty) {
            return Ok(vec![]);
        }

        tracing::info!(
            "Rescan filters ({}-{}) for new scripts across {} wallets",
            batch.start_height(),
            batch.end_height(),
            new_scripts.len()
        );

        // Before the empty-filters return: leaving them untested would make
        // every later commit attempt rescan the same set.
        if let Some(batch) = self.active_batches.get_mut(&batch_start) {
            for (wallet_id, by_pass) in new_scripts {
                batch.mark_tested(*wallet_id, by_pass.values().flatten());
            }
            for (wallet_id, elements) in &filter_elements {
                batch.mark_tested(*wallet_id, elements);
            }
        }

        let Some(batch) = self.active_batches.get(&batch_start) else {
            return Ok(vec![]);
        };
        if batch.filters().is_empty() {
            return Ok(vec![]);
        }
        let batch_filters = batch.shared_filters();

        // A match through a newly tested filter element has no known pass, so
        // its block is re-applied once per element and batch.
        let mut block_to_wallets: BTreeMap<FilterMatchKey, BTreeMap<WalletId, RescanMatch>> =
            BTreeMap::new();
        for (wallet_id, by_pass) in new_scripts {
            let elements = filter_elements.remove(wallet_id).unwrap_or_default();
            let scripts_vec: Vec<ScriptBuf> = by_pass.values().flatten().cloned().collect();
            if scripts_vec.is_empty() && elements.is_empty() {
                continue;
            }
            let min_synced = synced_heights.get(wallet_id).copied().unwrap_or(0);
            let matches =
                match_filters(&batch_filters, scripts_vec, elements.clone(), min_synced).await;
            for key in matches {
                let matched = rescan_match(batch_filters.get(&key), &key, by_pass, &elements);
                block_to_wallets.entry(key).or_default().insert(*wallet_id, matched);
            }
        }

        let mut events = Vec::new();
        let mut blocks_needed: BTreeMap<FilterMatchKey, BTreeSet<WalletId>> = BTreeMap::new();
        let mut new_blocks_count = 0;

        if !block_to_wallets.is_empty() {
            self.progress.add_matched(block_to_wallets.len() as u32);
        }
        for (key, matched) in block_to_wallets {
            let derived_at = matched.iter().map(|(id, m)| (*id, m.pass())).collect();
            let result = self.tracker.track_for_new_scripts(&key, batch_start, derived_at);
            if let BlockTrackResult::NewlyTracked {
                wallets,
            }
            | BlockTrackResult::InFlight {
                wallets,
            } = &result
            {
                for (wallet_id, m) in matched.iter().filter(|(id, _)| wallets.contains(*id)) {
                    if let Some(last_pass) = self.tracker.last_pass(&key, wallet_id) {
                        tracing::debug!(
                            "Re-applying block {} for wallet {}: last pass {}, matched {:?}",
                            key.height(),
                            wallet_id[..4].as_hex(),
                            last_pass,
                            m
                        );
                    }
                }
            }
            match result {
                BlockTrackResult::NewlyTracked {
                    wallets,
                } => {
                    blocks_needed.insert(key, wallets);
                    new_blocks_count += 1;
                }
                BlockTrackResult::InFlight {
                    wallets,
                } => {
                    blocks_needed.insert(key, wallets);
                }
                BlockTrackResult::AlreadyProcessed => {}
            }
        }

        // Update batch pending_blocks count for the genuinely new entries only.
        if new_blocks_count > 0 {
            if let Some(batch) = self.active_batches.get_mut(&batch_start) {
                batch.set_pending_blocks(batch.pending_blocks() + new_blocks_count);
            }
            tracing::info!("Rescan found {} additional blocks", new_blocks_count);
        }
        if !blocks_needed.is_empty() {
            events.push(SyncEvent::BlocksNeeded {
                blocks: blocks_needed,
                scan: self.scan,
            });
        }

        Ok(events)
    }

    /// Scan a specific batch, matching its filters against each behind-wallet's
    /// addresses individually so already-synced wallets are not redundantly
    /// rescanned.
    async fn scan_batch(&mut self, batch_start: u32) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        let (batch_end, filters_empty) = {
            let Some(batch) = self.active_batches.get_mut(&batch_start) else {
                tracing::debug!("scan_batch: batch {} not found", batch_start);
                return Ok(events);
            };

            tracing::debug!(
                "scan_batch: batch {}-{} has {} filters",
                batch.start_height(),
                batch.end_height(),
                batch.filters().len()
            );

            batch.mark_scanned();
            (batch.end_height(), batch.filters().is_empty())
        };

        // Snapshot per-wallet state for the wallets behind this batch's range.
        // A wallet whose `synced_height >= batch_end` is fully covered and is
        // skipped entirely, its scripts never even get tested against these
        // filters.
        let wallet = self.wallet.read().await;
        let mut behind = wallet.wallets_behind(batch_end);
        behind.retain(|id| self.known(&wallet, id));
        let mut wallet_states: Vec<WalletScanState> = Vec::new();
        for wallet_id in &behind {
            let synced = wallet.wallet_synced_height(wallet_id);
            // The scan query, which equals the monitored set today.
            let scripts = wallet.scan_script_pubkeys_for(wallet_id);
            // Bare owner/voting key hashes a compact filter carries beyond the
            // wallet's scriptPubKeys.
            let elements = wallet.monitored_filter_elements_for(wallet_id);
            if !scripts.is_empty() || !elements.is_empty() {
                wallet_states.push(WalletScanState {
                    id: *wallet_id,
                    synced,
                    scripts,
                    elements,
                });
            }
        }
        // Every behind wallet's coverage advances to `batch_end` once this
        // batch commits. That includes wallets without any monitored
        // addresses: they have nothing to match against these filters, so the
        // batch fully accounts for their range and their `synced_height` must
        // advance to keep `wallets_behind` from listing them on every future
        // batch. Each wallet's `account_generation` is snapshotted under the
        // same read lock as the behind set: commit refuses to advance a wallet
        // whose account set changed after this scan
        // (dashpay/rust-dashcore#649).
        let scanned_wallets: BTreeMap<WalletId, (u64, u32, u64)> = behind
            .iter()
            .map(|w| {
                let generation = wallet.wallet_account_generation(w);
                (*w, (generation, wallet.wallet_synced_height(w), wallet.wallet_removals(w)))
            })
            .collect();
        drop(wallet);

        if let Some(batch) = self.active_batches.get_mut(&batch_start) {
            batch.set_scanned_wallets(scanned_wallets);
            for state in &wallet_states {
                batch.mark_tested(state.id, &state.scripts);
                batch.mark_tested(state.id, &state.elements);
            }
        }

        if filters_empty {
            tracing::debug!("scan_batch: batch filters are empty, returning early");
            return Ok(events);
        }

        if wallet_states.is_empty() {
            // No addresses to scan, but `scanned_wallets` was still recorded
            // so any zero-address behind wallets advance at commit.
            tracing::trace!("scan_batch: no behind wallets with monitored addresses");
            return Ok(events);
        }

        // Single-pass union-then-attribute: build the union of all scripts
        // across behind wallets, run the filters once, then for each matched
        // block re-test per-wallet scripts to attribute the match correctly.
        let union_scripts: Vec<ScriptBuf> =
            wallet_states.iter().flat_map(|s| s.scripts.iter().cloned()).collect();
        let union_elements: Vec<Vec<u8>> =
            wallet_states.iter().flat_map(|s| s.elements.iter().cloned()).collect();
        let min_synced = wallet_states.iter().map(|s| s.synced).min().unwrap_or(0);

        // Pre-group each wallet's scripts by length once; reused across every matched filter.
        let wallet_queries: Vec<(WalletId, u32, FilterQuery)> = wallet_states
            .iter()
            .map(|s| {
                let mut query: FilterQuery = s.scripts.iter().map(|sp| sp.as_bytes()).collect();
                for element in &s.elements {
                    query.push(element);
                }
                (s.id, s.synced, query)
            })
            .collect();

        let block_to_wallets = {
            let Some(batch) = self.active_batches.get(&batch_start) else {
                return Ok(events);
            };
            let batch_filters = batch.shared_filters();

            let matches =
                match_filters(&batch_filters, union_scripts, union_elements, min_synced).await;
            let mut block_to_wallets: BTreeMap<FilterMatchKey, BTreeSet<WalletId>> =
                BTreeMap::new();
            for key in matches {
                let Some(filter) = batch_filters.get(&key) else {
                    tracing::warn!(
                        "skipping unmatched filter key at height {}: hash {}",
                        key.height(),
                        key.hash()
                    );
                    continue;
                };
                for (wallet_id, wallet_synced, query) in &wallet_queries {
                    if key.height() <= *wallet_synced {
                        continue;
                    }
                    let matched = match filter.match_any(key.hash(), query) {
                        Ok(matched) => matched,
                        Err(e) => {
                            tracing::warn!(
                                "filter match_any error during attribution at height {}: {}; treating as non-match",
                                key.height(),
                                e
                            );
                            false
                        }
                    };
                    if matched {
                        block_to_wallets.entry(key.clone()).or_default().insert(*wallet_id);
                    }
                }
            }
            block_to_wallets
        };

        tracing::info!(
            "Batch {}-{}: found {} matching blocks across {} behind wallets",
            batch_start,
            batch_end,
            block_to_wallets.len(),
            wallet_states.len()
        );

        if block_to_wallets.is_empty() {
            return Ok(events);
        }

        self.progress.add_matched(block_to_wallets.len() as u32);

        // Either (re)queue the block via `BlocksNeeded` or skip if every
        // candidate wallet already has it processed. In-flight blocks still
        // re-emit so the BlocksPipeline merges any late-arriving wallet ids.
        let mut blocks_needed: BTreeMap<FilterMatchKey, BTreeSet<WalletId>> = BTreeMap::new();
        let mut new_blocks_count = 0;
        for (key, wallets) in block_to_wallets {
            match self.tracker.track(&key, batch_start, wallets) {
                BlockTrackResult::NewlyTracked {
                    wallets,
                } => {
                    blocks_needed.insert(key, wallets);
                    new_blocks_count += 1;
                }
                BlockTrackResult::InFlight {
                    wallets,
                } => {
                    blocks_needed.insert(key, wallets);
                }
                BlockTrackResult::AlreadyProcessed => {}
            }
        }

        // Update batch pending_blocks count for the genuinely new entries only.
        if new_blocks_count > 0 {
            if let Some(batch) = self.active_batches.get_mut(&batch_start) {
                batch.set_pending_blocks(batch.pending_blocks() + new_blocks_count);
            }
        }

        if !blocks_needed.is_empty() {
            events.push(SyncEvent::BlocksNeeded {
                blocks: blocks_needed,
                scan: self.scan,
            });
        }

        Ok(events)
    }

    /// Whether a filter-header tip, from an event or the stored tip, is above the stored filter
    /// headers, or above a shorter header chain whose filter headers are cut next: a late event of
    /// a branch since cut, which asks for nothing (BL-1117).
    pub(super) async fn above_stored_filter_headers(&self, tip: u32) -> SyncResult<bool> {
        let stored = self.filter_header_storage.read().await.get_filter_tip_height().await?;
        let blocks = self.header_storage.read().await.get_tip_height().await;
        let ceiling = stored.map(|stored| blocks.map_or(stored, |b| stored.min(b)));
        let above = tip > ceiling.unwrap_or(0);
        if above {
            tracing::debug!("Filter headers to {tip} dropped: stored to {ceiling:?}");
        }
        Ok(above)
    }

    /// The stored filter-header tip, when it is above the one the filters have taken.
    pub(super) async fn untaken_filter_header_tip(&self) -> SyncResult<Option<u32>> {
        let stored = self.filter_header_storage.read().await.get_filter_tip_height().await?;
        Ok(stored.filter(|tip| *tip > self.progress.filter_header_tip_height()))
    }

    /// Take a filter-header tip, from a filter-header event or from the stored tip at a tick,
    /// unless `above_stored_filter_headers` drops it.
    pub(super) async fn take_filter_header_tip(
        &mut self,
        tip: u32,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if self.above_stored_filter_headers(tip).await? {
            return Ok(vec![]);
        }
        self.handle_new_filter_headers(tip, network).await
    }

    /// Handle notification that new filter headers are available.
    /// Used via `take_filter_header_tip`, for the filter-header events and the synced tick.
    pub(super) async fn handle_new_filter_headers(
        &mut self,
        tip_height: u32,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.filter_pipeline.unpark();
        self.progress.update_filter_header_tip_height(tip_height);
        self.update_target_height(tip_height);

        match self.state() {
            SyncState::Syncing | SyncState::Synced
                if self.progress.committed_height() < self.progress.filter_header_tip_height() =>
            {
                // Transition back to Syncing so is_synced() returns false
                // until all new filters and matched blocks are fully processed.
                if self.state() == SyncState::Synced {
                    self.set_state(SyncState::Syncing);
                }

                self.filter_pipeline.extend_target(tip_height);
                if self.progress.stored_height() < self.progress.filter_header_tip_height() {
                    self.filter_pipeline
                        .send_pending(&mut self.requests, &self.header_storage)
                        .await?;
                }

                // Extend the processing boundary to the new tip whether or not a
                // historical rescan is still draining `active_batches`. A block
                // landing during a restart reinit window otherwise gets its body
                // downloaded but never a processing batch, freezing
                // `committed_height` one below tip.
                tracing::debug!("Processing new filter (target: {})", tip_height);
                return self.try_create_lookahead_batches().await;
            }
            SyncState::WaitingForConnections | SyncState::WaitForEvents => {
                // In-progress work preserved across a disconnect cycle. Don't
                // re-init via `start_download` — that would clobber existing
                // batches. Instead extend the target and let the eventual
                // `start_sync` (driven by `PeersUpdated`) resume from here.
                //
                // `is_idle()` for the same reason `start_sync` uses it: this is
                // the second route into `start_download`, and it asserts all
                // four conditions. `active_batches` alone is a strict subset —
                // a batch that finished downloading leaves it while its
                // verified output waits in `pending_batches` and its blocks
                // wait in the tracker, and `on_disconnect` moves the pipeline's
                // in-flight slots to pending rather than clearing them.
                //
                // Extending the target is the right answer for all four, not
                // just for active batches: `handle_message` keeps running
                // regardless of state (filters always want `CFilter`), so
                // `store_and_match_batches` drains the leftovers, and the next
                // filter-header event re-enters here once genuinely idle.
                if !self.is_idle() {
                    self.filter_pipeline.extend_target(tip_height);
                    return Ok(vec![]);
                }
                return self.start_download(network).await;
            }
            _ => {}
        }
        Ok(vec![])
    }
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage, F: FilterStorage, W: WalletInterface>
    std::fmt::Debug for FiltersManager<H, FH, F, W>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FiltersManager").field("progress", &self.progress).finish()
    }
}
#[cfg(test)]
#[path = "coinjoin_gap_discovery_tests.rs"]
mod coinjoin_gap_discovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::MessageType;
    use crate::storage::{
        BlockHeaderStorage, BlockStorage, DiskStorageManager, PersistentBlockHeaderStorage,
        PersistentBlockStorage, PersistentFilterHeaderStorage, PersistentFilterStorage,
        StorageManager,
    };
    use crate::sync::blocks::chain_tests::{manager_errors, reapply_round};
    use crate::sync::{BlocksManager, ManagerIdentifier, SyncManagerProgress};
    use crate::test_utils::{MockHeaderStorage, MockNetworkManager};
    use crate::types::{HashedBlock, HashedBlockHeader};
    use dashcore::bip158::BlockFilter;
    use dashcore::network::message::NetworkMessage;
    use dashcore::network::message_blockdata::Inventory;
    use dashcore::network::message_filter::CFilter;
    use dashcore::{Address, Header};
    use dashcore::{Block, Network, Transaction};
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::test_utils::{
        coinjoin_external_addresses, MockWallet, MockWalletState, MultiMockWallet, MOCK_WALLET_ID,
    };
    use key_wallet_manager::WalletManager;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    type TestFiltersManager = FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        PersistentFilterStorage,
        MockWallet,
    >;
    type TestSyncManager = dyn SyncManager;

    async fn create_test_manager() -> TestFiltersManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        FiltersManager::new(
            wallet,
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap()
    }

    async fn create_multi_test_manager<W: WalletInterface>(
        wallet: Arc<RwLock<W>>,
    ) -> FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        PersistentFilterStorage,
        W,
    > {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        FiltersManager::new(
            wallet,
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap()
    }

    /// Store `count` headers starting at `anchor`, so `get_start_height`
    /// reports `anchor`. That is the value the scan floor is read from.
    pub(super) async fn anchor_headers_at(
        storage: &Arc<RwLock<PersistentBlockHeaderStorage>>,
        anchor: u32,
        count: u32,
    ) {
        let headers = Header::dummy_batch(anchor..anchor + count);
        storage
            .write()
            .await
            .store_headers_at_height(
                &headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>(),
                anchor,
            )
            .await
            .unwrap();
    }

    /// Give an existing manager the checkpoint-sync shape: block headers,
    /// filter bodies and a filter header covering `anchor..=anchor + span`,
    /// with nothing below `anchor`. Seeds the storage the manager already
    /// holds, so its progress stays consistent with what it reads back.
    async fn seed_anchored_storage<W: WalletInterface + 'static>(
        manager: &FiltersManager<
            PersistentBlockHeaderStorage,
            PersistentFilterHeaderStorage,
            PersistentFilterStorage,
            W,
        >,
        anchor: u32,
        span: u32,
    ) {
        anchor_headers_at(&manager.header_storage, anchor, span + 1).await;

        let filter = BlockFilter::new(&[0u8; 32]);
        {
            let mut fs = manager.filter_storage.write().await;
            for height in anchor..=anchor + span {
                fs.store_filter(height, &filter.content).await.unwrap();
            }
        }

        // From the one below the anchor, as a checkpoint sync stores them. Non-zero,
        // since the segment store reads an all-zero filter header back as an empty slot.
        let mut filter_headers = vec![FilterHeader::from_byte_array([1u8; 32])];
        for _ in anchor..=anchor + span {
            filter_headers.push(filter.filter_header(filter_headers.last().unwrap()));
        }
        manager
            .filter_header_storage
            .write()
            .await
            .store_filter_headers_at_height(&filter_headers, anchor - 1)
            .await
            .unwrap();
    }

    /// Drain every `GetCFilters` request sent on `mock`.
    async fn drain_getcfilters(mock: &MockNetworkManager) -> usize {
        let count = mock
            .sent_messages()
            .await
            .iter()
            .filter(|msg| matches!(msg, NetworkMessage::GetCFilters(_)))
            .count();
        mock.clear_sent().await;
        count
    }

    /// Manager whose block headers start at `anchor` rather than genesis, the
    /// checkpoint-sync shape where the chain is anchored above a wallet's birth
    /// height. `get_start_height` is what the scan floor is derived from, so
    /// this reproduces the mainnet setup without depending on `Network`:
    /// `hd_wallet_sync_floor` is non-zero only for mainnet, which is why the
    /// rest of the suite never exercised a non-zero floor.
    ///
    /// Headers and filters both cover `anchor..=anchor + span`. Filter headers
    /// are stored so `handle_new_filter_headers` can drive a real download.
    async fn create_anchored_test_manager(anchor: u32, span: u32) -> TestFiltersManager {
        let manager = create_test_manager().await;
        seed_anchored_storage(&manager, anchor, span).await;
        manager
    }

    /// Set up a manager fully synced to height 100: block headers stored
    /// through the boundary block 101, filter bodies and filter headers
    /// persisted through 100, and progress anchored at 100. The returned
    /// boundary filter body for height 101 is fed in over the wire by callers.
    /// State is left untouched so each caller picks the reconnect or boot path.
    async fn setup_synced_manager_at_tip() -> (TestFiltersManager, Vec<Header>, BlockFilter) {
        let mut manager = create_test_manager().await;

        let headers = Header::dummy_batch(0..102);
        manager
            .header_storage
            .write()
            .await
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();

        let boundary_filter = BlockFilter::new(&[0u8; 32]);
        {
            let mut fs = manager.filter_storage.write().await;
            for h in 0..=100 {
                fs.store_filter(h, &boundary_filter.content).await.unwrap();
            }
        }

        // The prev header is non-zero because the segment store treats an
        // all-zero filter header as an empty (sentinel) slot.
        let prev_filter_header = FilterHeader::from_byte_array([1u8; 32]);
        manager
            .filter_header_storage
            .write()
            .await
            .store_filter_headers_at_height(
                &[prev_filter_header, boundary_filter.filter_header(&prev_filter_header)],
                100,
            )
            .await
            .unwrap();

        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 100);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(100);

        (manager, headers, boundary_filter)
    }

    /// Build a real `BlockFilter` for a single-output block paying `address`.
    fn filter_for_address(
        height: u32,
        address: &dashcore::Address,
    ) -> (FilterMatchKey, BlockFilter) {
        let tx = Transaction::dummy(address, 0..0, &[height as u64]);
        let block = Block::dummy(height, vec![tx]);
        let filter = BlockFilter::dummy(&block);
        (FilterMatchKey::new(height, block.block_hash()), filter)
    }

    /// A task woken by the timer driver, as a peer reader is woken by the I/O driver,
    /// runs during a scan on the only worker. Each matching task holds a clone of
    /// `filters` until it finishes, so the probe sees the scan running.
    #[tokio::test]
    async fn a_scan_lets_a_task_waiting_on_the_driver_run() {
        let paid = Address::dummy(Network::Regtest, 0);
        let filters: HashMap<FilterMatchKey, BlockFilter> =
            (1..=2 * MATCH_CHUNK as u32).map(|height| filter_for_address(height, &paid)).collect();
        let filters = Arc::new(filters);
        let scripts: Vec<ScriptBuf> =
            (1..=2000).map(|id| Address::dummy(Network::Regtest, id).script_pubkey()).collect();

        let probe = tokio::spawn({
            let filters = Arc::clone(&filters);
            async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                Arc::strong_count(&filters) - 2
            }
        });
        match_filters(&filters, scripts, Vec::new(), 0).await;

        assert!(probe.await.unwrap() > 0, "the waiting task ran only after the scan");
    }

    #[tokio::test]
    async fn a_scan_matches_every_part_and_yields_between_parts() {
        let address = Address::dummy(Network::Regtest, 1);
        let filters: HashMap<FilterMatchKey, BlockFilter> = (1..=3 * MATCH_CHUNK as u32)
            .map(|height| filter_for_address(height, &address))
            .collect();
        let filters = Arc::new(filters);

        let scanning = Arc::new(AtomicBool::new(true));
        let probe = tokio::spawn({
            let scanning = Arc::clone(&scanning);
            async move {
                let mut runs = 0;
                while scanning.load(Ordering::SeqCst) {
                    runs += 1;
                    yield_now().await;
                }
                runs
            }
        });
        let matched = match_filters(&filters, vec![address.script_pubkey()], Vec::new(), 0).await;
        scanning.store(false, Ordering::SeqCst);

        assert_eq!(matched.len(), filters.len());
        assert!(probe.await.unwrap() >= 3, "another task must run between the scan's parts");
    }

    #[tokio::test]
    async fn test_filters_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::Filter);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), vec![MessageType::CFilter]);
        assert_eq!(manager.progress.committed_height(), 0);
        assert_eq!(manager.progress.stored_height(), 0);
        assert_eq!(manager.progress.target_height(), 0);
        assert_eq!(manager.progress.filter_header_tip_height(), 0);
    }

    #[tokio::test]
    async fn filters_manager_uses_tip_height_when_tip_pair_is_unavailable() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let headers = Arc::new(RwLock::new(MockHeaderStorage {
            tip_height: Some(7),
            ..Default::default()
        }));
        let manager =
            FiltersManager::new(wallet, headers, storage.filter_headers(), storage.filters())
                .await
                .unwrap();
        assert_eq!(manager.progress.target_height(), 7);
    }

    #[tokio::test]
    async fn test_filters_manager_new_restores_from_storage() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();

        // Set wallet committed height via last_processed_height (MockWallet default delegates)
        let mut wallet = MockWallet::new();
        wallet.update_wallet_synced_height(&MOCK_WALLET_ID, 50);
        let wallet = Arc::new(RwLock::new(wallet));

        // Pre-populate filter storage with filters at heights 1..=100
        let filters = storage.filters();
        {
            let mut filter_store = filters.write().await;
            for height in 1..=100 {
                filter_store.store_filter(height, &[0u8; 32]).await.unwrap();
            }
        }

        // Pre-populate block header storage with 300 headers for target_height
        let block_headers = Header::dummy_batch(0..300);
        storage
            .block_headers()
            .write()
            .await
            .store_headers(
                &block_headers
                    .iter()
                    .map(crate::types::HashedBlockHeader::from)
                    .collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Pre-populate filter header storage with headers at heights 1..=200
        let filter_headers = storage.filter_headers();
        {
            let dummy_headers = vec![FilterHeader::all_zeros(); 200];
            filter_headers
                .write()
                .await
                .store_filter_headers_at_height(&dummy_headers, 1)
                .await
                .unwrap();
        }

        let manager = FiltersManager::new(
            wallet,
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap();

        assert_eq!(manager.progress.committed_height(), 50);
        assert_eq!(manager.progress.stored_height(), 100);
        assert_eq!(manager.progress.target_height(), 299);
        assert_eq!(manager.progress.filter_header_tip_height(), 200);
    }

    #[tokio::test]
    async fn test_filters_manager_progress() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);
        manager.progress.update_stored_height(500);
        manager.progress.update_target_height(1000);
        manager.progress.add_processed(350);
        manager.progress.add_downloaded(250);
        manager.progress.add_matched(150);

        let manager_ref: &TestSyncManager = &manager;
        let progress = manager_ref.progress();
        if let SyncManagerProgress::Filters(progress) = progress {
            assert_eq!(progress.state(), SyncState::Syncing);
            assert_eq!(progress.stored_height(), 500);
            assert_eq!(progress.target_height(), 1000);
            assert_eq!(progress.processed(), 350);
            assert_eq!(progress.downloaded(), 250);
            assert_eq!(progress.matched(), 150);
            assert!(progress.last_activity().elapsed().as_secs() < 1);
        } else {
            panic!("Expected SyncManagerProgress::Filters");
        }
    }

    #[tokio::test]
    async fn test_filter_header_tip_height_is_monotonic() {
        let mut manager = create_test_manager().await;
        manager.progress.update_filter_header_tip_height(500);
        assert_eq!(manager.progress.filter_header_tip_height(), 500);

        // Lower value is rejected
        manager.progress.update_filter_header_tip_height(200);
        assert_eq!(manager.progress.filter_header_tip_height(), 500);

        // Equal value is rejected (no spurious activity bump)
        manager.progress.update_filter_header_tip_height(500);
        assert_eq!(manager.progress.filter_header_tip_height(), 500);

        // Higher value is accepted
        manager.progress.update_filter_header_tip_height(600);
        assert_eq!(manager.progress.filter_header_tip_height(), 600);
    }

    /// Lookahead is what lets scanning continue past a batch that cannot commit
    /// because a block it matched is still downloading, so it must actually reach
    /// the cap rather than stopping at whatever the first pass created.
    #[tokio::test]
    async fn test_lookahead_fills_to_the_cap_and_stops() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        // Far more headroom than the cap, so the cap is what stops it. The
        // filters themselves are still downloading, which is the state lookahead
        // exists for: the batches are created empty and scanned once they land.
        let tip = BATCH_PROCESSING_SIZE * (MAX_LOOKAHEAD_BATCHES as u32 + 4);
        manager.processing_height = 1;
        manager.progress.update_filter_header_tip_height(tip);
        manager.progress.update_target_height(tip);

        manager.try_create_lookahead_batches().await.unwrap();

        assert_eq!(manager.active_batches.len(), MAX_LOOKAHEAD_BATCHES);

        // A second pass adds nothing while the batches are still uncommitted.
        manager.try_create_lookahead_batches().await.unwrap();
        assert_eq!(manager.active_batches.len(), MAX_LOOKAHEAD_BATCHES);

        // The batches must tile the range contiguously from the processing head.
        let mut expected_start = manager.processing_height;
        for (&start, batch) in &manager.active_batches {
            assert_eq!(start, expected_start);
            expected_start = batch.end_height() + 1;
        }
    }

    #[tokio::test]
    async fn test_batch_commit_blocks_on_pending() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        // Manually create two batches
        let mut batch1 = FiltersBatch::new(0, 4999, HashMap::new());
        let batch2 = FiltersBatch::new(5000, 9999, HashMap::new());

        // batch1 has pending blocks, batch2 does not
        batch1.set_pending_blocks(1);

        manager.active_batches.insert(0, batch1);
        manager.active_batches.insert(5000, batch2);

        // Try to commit - should not commit anything since batch1 has pending blocks
        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.active_batches.len(), 2);
        // committed_height stays at initial value since nothing was committed
        assert!(manager.active_batches.contains_key(&0));
    }

    #[tokio::test]
    async fn test_batch_commit_succeeds_when_ready() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        // Create a batch with no pending blocks, scanned, and rescan complete
        let mut batch1 = FiltersBatch::new(0, 4999, HashMap::new());
        batch1.set_pending_blocks(0);
        batch1.mark_scanned();

        manager.active_batches.insert(0, batch1);

        // Commit should work
        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.active_batches.len(), 0);
        assert_eq!(manager.progress.committed_height(), 4999);
        // No wallets were recorded as scanned for this batch, so the per-wallet
        // synced_height stays at its initial value.
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 0);
    }

    async fn last_processed(multi: &Arc<RwLock<MultiMockWallet>>, id: &WalletId) -> u32 {
        multi.write().await.wallet_mut(id).last_processed_height
    }

    #[tokio::test]
    async fn test_batch_commit_advances_only_scanned_wallets() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        // First batch records MOCK_WALLET_ID as scanned, so its synced_height
        // advances to the batch end on commit.
        let mut batch1 = FiltersBatch::new(0, 4999, HashMap::new());
        batch1.set_pending_blocks(0);
        batch1.mark_scanned();
        batch1.set_scanned_wallets(BTreeMap::from([(MOCK_WALLET_ID, (0, 0, 0))]));
        manager.active_batches.insert(0, batch1);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.progress.committed_height(), 4999);
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 4999);
        assert_eq!(manager.wallet.read().await.last_processed_height(), 4999);

        // Second batch leaves scanned_wallets empty (nothing to scan in this
        // range), so the per-wallet synced_height stays put even though the
        // committed_height advances.
        let mut batch2 = FiltersBatch::new(5000, 9999, HashMap::new());
        batch2.set_pending_blocks(0);
        batch2.mark_scanned();
        manager.active_batches.insert(5000, batch2);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.progress.committed_height(), 9999);
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 4999);
        assert_eq!(manager.wallet.read().await.last_processed_height(), 4999);
    }

    /// Two wallets in the same batch: only the wallet recorded in
    /// `scanned_wallets` advances, the other stays put even after commit.
    #[tokio::test]
    async fn test_batch_commit_advances_only_recorded_wallet_with_two_wallets() {
        let wallet_a: WalletId = [0xAA; 32];
        let wallet_b: WalletId = [0xBB; 32];
        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(wallet_a, MockWalletState::default());
            w.insert_wallet(wallet_b, MockWalletState::default());
        }
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // Batch records only wallet_a as scanned. wallet_b is excluded.
        let mut batch = FiltersBatch::new(0, 4999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(0, batch);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.progress.committed_height(), 4999);
        assert_eq!(multi.read().await.wallet_synced_height(&wallet_a), 4999);
        assert_eq!(multi.read().await.wallet_synced_height(&wallet_b), 0);
        assert_eq!(last_processed(&multi, &wallet_a).await, 4999);
        assert_eq!(last_processed(&multi, &wallet_b).await, 0);
    }

    /// Contiguity guard (dashpay/rust-dashcore#649): a batch scanned before an
    /// account-add rewinds the wallet's checkpoint must NOT clobber the rewound
    /// value forward at commit time — otherwise the account-addition rescan is
    /// silently cancelled. The wallet stays behind and the tick picks it up.
    #[tokio::test]
    async fn mid_flight_account_add_does_not_clobber_rescan_floor() {
        let wallet_a: WalletId = [0xAA; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        {
            let mut w = multi.write().await;
            // Already synced up to 4999, so the next batch legitimately starts at 5000.
            w.insert_wallet(
                wallet_a,
                MockWalletState {
                    synced_height: 4999,
                    ..MockWalletState::default()
                },
            );
        }
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // Batch [5000..9999] scanned with wallet_a recorded, ready to commit.
        let mut batch = FiltersBatch::new(5000, 9999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(5000, batch);

        // Simulate an account being added mid-flight: the wallet's checkpoint is
        // rewound to just below birth, far below this batch's start.
        multi.write().await.wallet_mut(&wallet_a).synced_height = 49;

        manager.try_commit_batches().await.unwrap();

        // committed_height still advances (chain progress), but the wallet's
        // checkpoint is NOT dragged forward over the gap it must rescan.
        assert_eq!(manager.progress.committed_height(), 9999);
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            49,
            "the rewound checkpoint must survive commit — the batch is non-contiguous with it"
        );
        assert_eq!(
            last_processed(&multi, &wallet_a).await,
            0,
            "a batch that cannot certify coverage cannot certify maturity either"
        );
        // The wallet is still behind, so the next tick rescans it.
        assert!(
            multi.read().await.wallets_behind(9999).contains(&wallet_a),
            "the wallet remains behind and is picked up by the tick rescan"
        );

        // Under an anchor, only heights strictly below it are out of scope. A
        // gap between the anchor and the batch is still a gap, so the floor
        // must not be read as "anything below the batch is fine".
        let wallet_b: WalletId = [0xBB; 32];
        multi.write().await.insert_wallet(wallet_b, MockWalletState::default());
        let mut manager = create_multi_test_manager(multi.clone()).await;
        anchor_headers_at(&manager.header_storage, 200_000, 2).await;
        manager.set_state(SyncState::Syncing);

        let mut batch = FiltersBatch::new(205_000, 209_999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_b, (0, 0, 0))]));
        manager.active_batches.insert(205_000, batch);

        manager.try_commit_batches().await.unwrap();

        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_b),
            0,
            "heights 200000..204999 are reachable and were never scanned, so the batch cannot certify"
        );
        assert_eq!(last_processed(&multi, &wallet_b).await, 0);
    }

    /// The contiguity guard is transparent in normal operation: contiguous
    /// ascending batches advance each wallet's checkpoint exactly as before.
    #[tokio::test]
    async fn contiguity_guard_permits_normal_advance() {
        let wallet_a: WalletId = [0xCC; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        multi.write().await.insert_wallet(wallet_a, MockWalletState::default());
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // First batch starts at 0 = synced_height (0) + ... the wallet is fresh,
        // so this batch is contiguous and advances the checkpoint.
        let mut batch1 = FiltersBatch::new(0, 4999, HashMap::new());
        batch1.set_pending_blocks(0);
        batch1.mark_scanned();
        batch1.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(0, batch1);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(multi.read().await.wallet_synced_height(&wallet_a), 4999);

        // Second batch starts exactly at synced_height + 1 = 5000: still
        // contiguous, so it advances too.
        let mut batch2 = FiltersBatch::new(5000, 9999, HashMap::new());
        batch2.set_pending_blocks(0);
        batch2.mark_scanned();
        batch2.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(5000, batch2);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            9999,
            "contiguous ascending batches advance the checkpoint unchanged by the guard"
        );
    }

    /// Marvin QA-001 round 2: two wallets in the SAME batch, only one of them
    /// rewound mid-flight (simulating an account add on wallet_a only). The
    /// contiguity guard must block wallet_a's advance while still advancing
    /// wallet_b normally — a per-wallet leak here would either strand a
    /// healthy wallet or silently clobber the rewound one.
    #[tokio::test]
    async fn contiguity_guard_is_per_wallet_not_batch_wide() {
        let wallet_a: WalletId = [0xAA; 32];
        let wallet_b: WalletId = [0xBB; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_a,
                MockWalletState {
                    synced_height: 4999,
                    ..MockWalletState::default()
                },
            );
            w.insert_wallet(
                wallet_b,
                MockWalletState {
                    synced_height: 4999,
                    ..MockWalletState::default()
                },
            );
        }
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // Batch [5000..9999] scanned with BOTH wallets recorded.
        let mut batch = FiltersBatch::new(5000, 9999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0)), (wallet_b, (0, 0, 0))]));
        manager.active_batches.insert(5000, batch);

        // Only wallet_a gets an account added mid-flight (rewound). wallet_b
        // is untouched and remains legitimately contiguous with this batch.
        multi.write().await.wallet_mut(&wallet_a).synced_height = 49;

        manager.try_commit_batches().await.unwrap();

        assert_eq!(manager.progress.committed_height(), 9999);
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            49,
            "wallet_a's rewound checkpoint must survive commit"
        );
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_b),
            9999,
            "wallet_b was legitimately contiguous and must still advance despite \
             sharing a batch with a rewound wallet"
        );
    }

    /// Generation guard, mid-batch rewind (Codex QA round 3): batch
    /// [5000..9999] is scanned while the wallet sits at 9000, then an account
    /// add rewinds the checkpoint to 7499 — INSIDE the batch's range. The
    /// height-only contiguity check (7500 >= 5000) cannot see anything wrong,
    /// but heights 7500..=9999 were scanned without the new account's scripts
    /// (and 7500..=9000 were not attributed to this wallet at all), so the
    /// commit must not certify them. The `account_generation` snapshot taken
    /// at scan time is what blocks it (dashpay/rust-dashcore#649).
    #[tokio::test]
    async fn account_add_rewind_inside_batch_range_does_not_certify_unscanned_gap() {
        let wallet_a: WalletId = [0xAA; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        multi.write().await.insert_wallet(
            wallet_a,
            MockWalletState {
                synced_height: 9000,
                ..MockWalletState::default()
            },
        );
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // Batch [5000..9999] scanned while the wallet's generation was 0.
        let mut batch = FiltersBatch::new(5000, 9999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(5000, batch);

        // Account added mid-flight: checkpoint rewound to birth-1 = 7499,
        // generation bumped — both done by the same rewind in key-wallet.
        {
            let mut w = multi.write().await;
            let state = w.wallet_mut(&wallet_a);
            state.synced_height = 7499;
            state.account_generation = 1;
        }

        manager.try_commit_batches().await.unwrap();

        assert_eq!(manager.progress.committed_height(), 9999);
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            7499,
            "a rewind INSIDE the batch range must survive commit: 7500..=9999 were \
             scanned without the new account's scripts"
        );
        assert_eq!(
            last_processed(&multi, &wallet_a).await,
            0,
            "scripts the scan never tested cannot certify maturity"
        );
        assert!(
            multi.read().await.wallets_behind(9999).contains(&wallet_a),
            "the wallet remains behind and is picked up by the tick rescan"
        );
    }

    /// Generation guard, height-invisible account add: the wallet still sits
    /// at its birth floor (999) when batch [1000..5999] is scanned, an account
    /// is added (the rewind moves nothing — the checkpoint is already at the
    /// floor), and the batch then commits. No height-based check can detect
    /// this: the batch is perfectly contiguous with the unchanged checkpoint,
    /// yet it was scanned without the new account's scripts. Only the
    /// generation mismatch blocks the advance (dashpay/rust-dashcore#649).
    #[tokio::test]
    async fn account_add_with_unmoved_checkpoint_still_blocks_commit_advance() {
        let wallet_a: WalletId = [0xAA; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        multi.write().await.insert_wallet(
            wallet_a,
            MockWalletState {
                synced_height: 999,
                ..MockWalletState::default()
            },
        );
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        let mut batch = FiltersBatch::new(1000, 5999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 0, 0))]));
        manager.active_batches.insert(1000, batch);

        // Account added mid-flight; the checkpoint is already at the birth
        // floor so ONLY the generation moves.
        multi.write().await.wallet_mut(&wallet_a).account_generation = 1;

        manager.try_commit_batches().await.unwrap();

        assert_eq!(manager.progress.committed_height(), 5999);
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            999,
            "an account add that moved no heights must still block the advance — \
             the batch was scanned without the new account's scripts"
        );

        // Same thing under an anchor, where the contiguity check passes on the
        // floor and the generation guard is the only thing left holding the
        // advance back.
        let wallet_b: WalletId = [0xBB; 32];
        multi.write().await.insert_wallet(wallet_b, MockWalletState::default());
        let mut manager = create_multi_test_manager(multi.clone()).await;
        anchor_headers_at(&manager.header_storage, 200_000, 2).await;
        manager.set_state(SyncState::Syncing);

        let mut batch = FiltersBatch::new(200_000, 204_999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_b, (0, 0, 0))]));
        manager.active_batches.insert(200_000, batch);

        multi.write().await.wallet_mut(&wallet_b).account_generation = 1;

        manager.try_commit_batches().await.unwrap();

        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_b),
            0,
            "the floor satisfies contiguity here, so the generation guard alone must block it"
        );
    }

    /// A wallet cut below its birth is certified by a batch that starts at its
    /// birth, and by none that starts above it: those heights are a real gap.
    #[tokio::test]
    async fn only_heights_below_the_birth_are_no_gap() {
        for (batch_start, expected) in [(1005, 1999), (1006, 1000)] {
            let wallet_a: WalletId = [0xEE; 32];
            let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
            multi.write().await.insert_wallet(
                wallet_a,
                MockWalletState {
                    synced_height: 1000,
                    ..MockWalletState::default()
                },
            );
            multi.write().await.set_birth_height(wallet_a, 1005);
            // Without a birth of its own, so the scan floor stays below the other's.
            multi.write().await.insert_wallet([0xEF; 32], MockWalletState::default());
            let mut manager = create_multi_test_manager(multi.clone()).await;
            manager.set_state(SyncState::Syncing);
            let mut batch = FiltersBatch::new(batch_start, 1999, HashMap::new());
            batch.set_pending_blocks(0);
            batch.mark_scanned();
            batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (0, 1000, 0))]));
            manager.active_batches.insert(batch_start, batch);

            manager.try_commit_batches().await.unwrap();

            assert_eq!(manager.progress.committed_height(), 1999);
            let synced = multi.read().await.wallet_synced_height(&wallet_a);
            assert_eq!(synced, expected, "batch from {batch_start}");
        }
    }

    /// A generation bump after commit does not retroactively matter, and an
    /// unchanged generation lets contiguous batches advance exactly as before:
    /// the guard is transparent in normal operation.
    #[tokio::test]
    async fn generation_guard_transparent_when_generation_unchanged() {
        let wallet_a: WalletId = [0xDD; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        multi.write().await.insert_wallet(
            wallet_a,
            MockWalletState {
                // A wallet whose generation is already nonzero (accounts were
                // added before this scan): the snapshot captures the CURRENT
                // value, so commit still advances.
                account_generation: 3,
                ..MockWalletState::default()
            },
        );
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        let mut batch = FiltersBatch::new(0, 4999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, (3, 0, 0))]));
        manager.active_batches.insert(0, batch);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            4999,
            "matching generation snapshot advances the checkpoint unchanged by the guard"
        );
    }

    /// `scan_batch` with two wallets at different `synced_height` values:
    /// only the wallet whose synced_height is below the matching block's
    /// height should be attributed.
    #[tokio::test]
    async fn test_scan_batch_attributes_per_wallet_height() {
        let wallet_low: WalletId = [0x01; 32];
        let wallet_high: WalletId = [0x02; 32];
        let address_low = dashcore::Address::dummy(Network::Regtest, 1);
        let address_high = dashcore::Address::dummy(Network::Regtest, 2);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            // wallet_low is behind: synced_height=10, will see filters above 10.
            w.insert_wallet(
                wallet_low,
                MockWalletState {
                    addresses: vec![address_low.clone()],
                    synced_height: 10,
                    last_processed_height: 10,
                    account_generation: 0,
                },
            );
            // wallet_high is mostly synced: synced_height=50, only sees > 50.
            w.insert_wallet(
                wallet_high,
                MockWalletState {
                    addresses: vec![address_high.clone()],
                    synced_height: 50,
                    last_processed_height: 50,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        // Build a batch with three filters: at 30 paying wallet_low's address,
        // at 60 paying wallet_high's address, at 70 paying wallet_low's address.
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        let (key_30, f_30) = filter_for_address(30, &address_low);
        let (key_60, f_60) = filter_for_address(60, &address_high);
        let (key_70, f_70) = filter_for_address(70, &address_low);
        filters.insert(key_30.clone(), f_30);
        filters.insert(key_60.clone(), f_60);
        filters.insert(key_70.clone(), f_70);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        let events = manager.scan_batch(0).await.unwrap();

        // Find the BlocksNeeded event.
        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event");

        // Block at 30 only attributable to wallet_low (height <= wallet_high.synced)
        let attr_30 = blocks.get(&key_30).expect("entry for height 30");
        assert!(attr_30.contains(&wallet_low));
        assert!(!attr_30.contains(&wallet_high));

        // Block at 60 only attributable to wallet_high (matches its address);
        // wallet_low's address does not match so it shouldn't be there either.
        let attr_60 = blocks.get(&key_60).expect("entry for height 60");
        assert!(attr_60.contains(&wallet_high));
        assert!(!attr_60.contains(&wallet_low));

        // Block at 70 only attributable to wallet_low: matches wallet_low's
        // address, and wallet_high's address does not match this filter.
        let attr_70 = blocks.get(&key_70).expect("entry for height 70");
        assert!(attr_70.contains(&wallet_low));
        assert!(!attr_70.contains(&wallet_high));
    }

    /// `scan_batch` matches filters against the wallet's scan query
    /// (`scan_script_pubkeys_for`), not the full monitored set: a monitored
    /// script the scan query does not carry must not pull its block in.
    #[tokio::test]
    async fn test_scan_batch_uses_pruned_scan_query() {
        let wallet_id: WalletId = [0x03; 32];
        let dead_address = dashcore::Address::dummy(Network::Regtest, 1);
        let live_address = dashcore::Address::dummy(Network::Regtest, 2);

        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_id,
                MockWalletState {
                    addresses: vec![dead_address.clone(), live_address.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
            // The scan query excludes the dead address.
            w.set_scan_addresses(wallet_id, vec![live_address.clone()]);
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        let (key_dead, f_dead) = filter_for_address(30, &dead_address);
        let (key_live, f_live) = filter_for_address(60, &live_address);
        filters.insert(key_dead.clone(), f_dead);
        filters.insert(key_live.clone(), f_live);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        let events = manager.scan_batch(0).await.unwrap();

        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event");

        assert!(blocks.contains_key(&key_live), "block paying the scan-query address is needed");
        assert!(
            !blocks.contains_key(&key_dead),
            "block paying only the pruned address must not be downloaded"
        );
    }

    /// `rescan_batch` with multiple wallets in `scripts_by_wallet`:
    /// each wallet's new scripts are matched independently and the
    /// attribution is correct in the emitted `BlocksNeeded`.
    #[tokio::test]
    async fn test_rescan_batch_attributes_per_wallet_addresses() {
        let wallet_a: WalletId = [0x0A; 32];
        let wallet_b: WalletId = [0x0B; 32];
        let address_a = dashcore::Address::dummy(Network::Regtest, 11);
        let address_b = dashcore::Address::dummy(Network::Regtest, 22);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(wallet_a, MockWalletState::default());
            w.insert_wallet(wallet_b, MockWalletState::default());
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        let (key_a, f_a) = filter_for_address(15, &address_a);
        let (key_b, f_b) = filter_for_address(25, &address_b);
        filters.insert(key_a.clone(), f_a);
        filters.insert(key_b.clone(), f_b);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);

        let mut new_scripts: HashMap<WalletId, DerivedScripts> = HashMap::new();
        new_scripts.insert(
            wallet_a,
            DerivedScripts::from([(0, HashSet::from([address_a.script_pubkey()]))]),
        );
        new_scripts.insert(
            wallet_b,
            DerivedScripts::from([(0, HashSet::from([address_b.script_pubkey()]))]),
        );

        let events = manager.rescan_batch(0, &new_scripts).await.unwrap();

        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event");

        let attr_a = blocks.get(&key_a).expect("entry for wallet_a's match");
        assert!(attr_a.contains(&wallet_a));
        assert!(!attr_a.contains(&wallet_b));

        let attr_b = blocks.get(&key_b).expect("entry for wallet_b's match");
        assert!(attr_b.contains(&wallet_b));
        assert!(!attr_b.contains(&wallet_a));
    }

    /// `rescan_batch` re-queues an already processed block only when its last
    /// pass ran no later than the pass that derived the newest scripts matching it.
    /// The mock wallet keeps the default `checks_derived_addresses`, so the
    /// deriving block itself is re-queued.
    #[tokio::test]
    async fn test_rescan_batch_reprocesses_already_processed_block() {
        let old_address = Address::dummy(Network::Regtest, 33);
        let new_address = Address::dummy(Network::Regtest, 34);
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        let (key_20, filter_20) = filter_for_address(20, &old_address);
        let (key_30, filter_30) = filter_for_address(30, &old_address);
        let (key_40, filter_40) = filter_for_address(40, &new_address);
        let filters = HashMap::from([
            (key_20.clone(), filter_20),
            (key_30.clone(), filter_30),
            (key_40.clone(), filter_40),
        ]);
        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);

        let wallets = BTreeSet::from([MOCK_WALLET_ID]);
        let pass_20 = manager.tracker.record_processed(20, *key_20.hash(), &wallets);
        manager.tracker.record_processed(30, *key_30.hash(), &wallets);
        let pass_40 = manager.tracker.record_processed(40, *key_40.hash(), &wallets);

        // Block 20's pass derived `old_address`, a pass after block 40's derived `new_address`.
        let new_scripts = HashMap::from([(
            MOCK_WALLET_ID,
            DerivedScripts::from([
                (pass_20, HashSet::from([old_address.script_pubkey()])),
                (pass_40 + 1, HashSet::from([new_address.script_pubkey()])),
            ]),
        )]);

        let events = manager.rescan_batch(0, &new_scripts).await.unwrap();

        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event for the re-queued blocks");
        // Block 20 ran the pass that derived `old_address`, block 40 ran before
        // `new_address` existed.
        assert!(blocks.get(&key_20).expect("block 20 re-queued").contains(&MOCK_WALLET_ID));
        assert!(blocks.get(&key_40).expect("block 40 re-queued").contains(&MOCK_WALLET_ID));
        // Block 30 ran after `old_address` was derived.
        assert!(!blocks.contains_key(&key_30), "block 30 already saw `old_address`");

        // Each re-queued block is accounted exactly once so the batch cannot
        // commit before its re-processing completes.
        assert_eq!(manager.active_batches.get(&0).unwrap().pending_blocks(), 2);
    }

    /// `rescan_batch` honours each wallet's own `synced_height`: a new
    /// address belonging to a wallet that has already advanced past a height
    /// must not produce a `BlocksNeeded` for that height, even when the
    /// filter for that height matches the new address. Two wallets at
    /// different heights are exercised so that both the include-above and
    /// skip-below paths run.
    #[tokio::test]
    async fn test_rescan_batch_skips_below_per_wallet_synced_height() {
        let wallet_low: WalletId = [0xA1; 32];
        let wallet_high: WalletId = [0xA2; 32];
        let address_low = dashcore::Address::dummy(Network::Regtest, 41);
        let address_high = dashcore::Address::dummy(Network::Regtest, 42);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_low,
                MockWalletState {
                    addresses: vec![],
                    synced_height: 20,
                    last_processed_height: 20,
                    account_generation: 0,
                },
            );
            w.insert_wallet(
                wallet_high,
                MockWalletState {
                    addresses: vec![],
                    synced_height: 60,
                    last_processed_height: 60,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        // Filters at 30 (matches wallet_low) and 70 (matches wallet_high).
        // For wallet_low (synced=20), height 30 is fresh and 70 is also fresh
        // since 70 > 20. For wallet_high (synced=60), height 30 is below its
        // synced_height so it must be skipped, while 70 is fresh.
        let (key_30, f_30) = filter_for_address(30, &address_low);
        let (key_70, f_70) = filter_for_address(70, &address_high);
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        filters.insert(key_30.clone(), f_30);
        filters.insert(key_70.clone(), f_70);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);

        // wallet_high also "discovers" address_low's script to demonstrate
        // that even when a new script would match a low height, the per-wallet
        // synced_height filter prevents emitting it.
        let mut new_scripts: HashMap<WalletId, DerivedScripts> = HashMap::new();
        new_scripts.insert(
            wallet_low,
            DerivedScripts::from([(0, HashSet::from([address_low.script_pubkey()]))]),
        );
        new_scripts.insert(
            wallet_high,
            DerivedScripts::from([(
                0,
                HashSet::from([address_low.script_pubkey(), address_high.script_pubkey()]),
            )]),
        );

        let events = manager.rescan_batch(0, &new_scripts).await.unwrap();

        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event");

        // wallet_low must see height 30, wallet_high must NOT (synced=60>30).
        let attr_30 = blocks.get(&key_30).expect("entry at height 30 for wallet_low");
        assert!(attr_30.contains(&wallet_low));
        assert!(!attr_30.contains(&wallet_high));

        // wallet_high must see height 70 since 70 > 60.
        let attr_70 = blocks.get(&key_70).expect("entry at height 70 for wallet_high");
        assert!(attr_70.contains(&wallet_high));
    }

    /// `scan_batch` for a behind wallet with no monitored addresses still
    /// records the wallet in `scanned_wallets` so its `synced_height`
    /// advances at commit. Otherwise zero-address wallets would be listed by
    /// `wallets_behind` on every batch forever.
    #[tokio::test]
    async fn test_scan_batch_advances_zero_address_wallet() {
        let wallet_id: WalletId = [0xCC; 32];
        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(wallet_id, MockWalletState::default());
        }
        let mut manager = create_multi_test_manager(multi.clone()).await;
        manager.set_state(SyncState::Syncing);

        // Batch with one filter at height 50 (irrelevant: wallet has no addresses).
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        let throwaway_address = dashcore::Address::dummy(Network::Regtest, 99);
        let (key, filter) = filter_for_address(50, &throwaway_address);
        filters.insert(key, filter);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        let events = manager.scan_batch(0).await.unwrap();
        assert!(events.is_empty(), "no addresses should mean no BlocksNeeded events");

        // Mark batch ready so commit can run, then commit.
        if let Some(b) = manager.active_batches.get_mut(&0) {
            b.set_pending_blocks(0);
        }
        manager.try_commit_batches().await.unwrap();

        // Wallet had no addresses, but it was behind, so its synced_height
        // advances to the batch end after commit.
        assert_eq!(multi.read().await.wallet_synced_height(&wallet_id), 99);
    }

    /// `scan_batch` after a runtime-added wallet whose address matches a
    /// block already in flight must re-emit `BlocksNeeded` so the
    /// `BlocksPipeline` merges the new wallet id into the pending set.
    #[tokio::test]
    async fn test_scan_batch_in_flight_re_emits_for_late_wallet() {
        let wallet_id: WalletId = [0xDD; 32];
        let address = dashcore::Address::dummy(Network::Regtest, 7);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_id,
                MockWalletState {
                    addresses: vec![address.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        // One matching filter at height 40.
        let (key_40, f_40) = filter_for_address(40, &address);
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        filters.insert(key_40.clone(), f_40);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        // Pre-seed the tracker so `tracker.track` returns InFlight.
        manager.tracker.track(&key_40, 0, BTreeSet::from([wallet_id]));

        let events = manager.scan_batch(0).await.unwrap();

        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("InFlight path must still emit BlocksNeeded for wallet-set merge");
        let attribution = blocks.get(&key_40).expect("entry for the in-flight block");
        assert!(attribution.contains(&wallet_id));
    }

    /// A re-application that derives scripts reports them with its own pass.
    /// A block applied after it already saw them, so the rescan before the
    /// commit does not apply that block again.
    #[tokio::test]
    async fn test_scripts_derived_by_a_re_application_carry_its_pass() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let watched = Address::dummy(Network::Regtest, 61);
        let derived = Address::dummy(Network::Regtest, 62);

        // Applying block 30 re-applies the stored block 50, which derives
        // `derived`. Block 60 pays both addresses and is applied afterwards.
        let mut wallet = MockWallet::new();
        wallet.set_addresses(vec![watched.clone()]);
        wallet.set_reapply_heights(30, BTreeSet::from([50]));
        wallet.set_derived_addresses(50, vec![derived.clone()]);
        let wallet = Arc::new(RwLock::new(wallet));

        let block_30 =
            HashedBlock::dummy(30, vec![Transaction::dummy(&watched, 0..0, &[30])]).block().clone();
        let block_50 =
            HashedBlock::dummy(50, vec![Transaction::dummy(&watched, 0..0, &[50])]).block().clone();
        let block_60 = HashedBlock::dummy(
            60,
            vec![
                Transaction::dummy(&watched, 0..0, &[60]),
                Transaction::dummy(&derived, 0..0, &[61]),
            ],
        )
        .block()
        .clone();
        let key_60 = FilterMatchKey::new(60, block_60.block_hash());
        let filters = HashMap::from([
            (FilterMatchKey::new(30, block_30.block_hash()), BlockFilter::dummy(&block_30)),
            (key_60.clone(), BlockFilter::dummy(&block_60)),
        ]);
        {
            let blocks = storage.blocks();
            let mut blocks = blocks.write().await;
            for (height, block) in [(30, &block_30), (50, &block_50), (60, &block_60)] {
                blocks.store_block(height, HashedBlock::from(block)).await.unwrap();
            }
        }

        let mut filters_manager = FiltersManager::new(
            Arc::clone(&wallet),
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap();
        filters_manager.set_state(SyncState::Syncing);
        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        filters_manager.active_batches.insert(0, batch);
        filters_manager.progress.update_stored_height(99);
        filters_manager.progress.update_filter_header_tip_height(99);
        let mut blocks_manager =
            BlocksManager::new(Arc::clone(&wallet), storage.block_headers(), storage.blocks())
                .await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let needed = filters_manager.try_process_batch().await.unwrap();
        let mut requested_60 = 0;
        for event in &needed {
            for processed in blocks_manager.handle_sync_event(event, &network).await.unwrap() {
                for event in filters_manager.handle_sync_event(&processed, &network).await.unwrap()
                {
                    if let SyncEvent::BlocksNeeded {
                        blocks,
                        ..
                    } = &event
                    {
                        requested_60 += usize::from(blocks.contains_key(&key_60));
                    }
                }
            }
        }

        assert_eq!(requested_60, 0, "block 60 was applied after `derived` existed");
        assert!(filters_manager.active_batches.is_empty(), "the batch commits");
        let processed = wallet.read().await.processed_blocks();
        let heights: Vec<u32> = processed.lock().await.iter().map(|(_, height)| *height).collect();
        assert_eq!(heights, vec![30, 50, 60]);
    }

    /// BL-1212: applying block 30 re-applies the stored block 50, and both reports carry the scan
    /// that asked for block 30. They are read only after a rescan reset whose scan asks for block
    /// 50: the re-application leaves that ask waiting, and the ask's own report finishes it.
    #[tokio::test]
    async fn a_re_application_from_before_a_rescan_leaves_the_new_ask_its_block() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let watched = Address::dummy(Network::Regtest, 64);
        let derived = Address::dummy(Network::Regtest, 65);
        let mut wallet = MockWallet::new();
        wallet.set_addresses(vec![watched.clone()]);
        wallet.set_reapply_heights(30, BTreeSet::from([50]));
        wallet.set_derived_addresses(50, vec![derived.clone()]);
        let wallet = Arc::new(RwLock::new(wallet));
        let [block_30, block_50] = [30u32, 50].map(|height| {
            let tx = Transaction::dummy(&watched, 0..0, &[u64::from(height)]);
            HashedBlock::dummy(height, vec![tx]).block().clone()
        });
        let key_30 = FilterMatchKey::new(30, block_30.block_hash());
        let key_50 = FilterMatchKey::new(50, block_50.block_hash());
        {
            let blocks = storage.blocks();
            let mut blocks = blocks.write().await;
            for (height, block) in [(30, &block_30), (50, &block_50)] {
                blocks.store_block(height, HashedBlock::from(block)).await.unwrap();
            }
        }

        let mut filters_manager = FiltersManager::new(
            Arc::clone(&wallet),
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap();
        filters_manager.set_state(SyncState::Syncing);
        filters_manager.progress.update_stored_height(99);
        filters_manager.progress.update_filter_header_tip_height(99);
        let mut blocks_manager =
            BlocksManager::new(Arc::clone(&wallet), storage.block_headers(), storage.blocks())
                .await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let scan_batch = |key: &FilterMatchKey, block: &Block| {
            let mut batch =
                FiltersBatch::new(0, 99, HashMap::from([(key.clone(), BlockFilter::dummy(block))]));
            batch.mark_verified();
            batch
        };

        filters_manager.active_batches.insert(0, scan_batch(&key_30, &block_30));
        let old_scan = filters_manager.scan;
        let mut reports = Vec::new();
        for event in filters_manager.try_process_batch().await.unwrap() {
            reports.extend(blocks_manager.handle_sync_event(&event, &network).await.unwrap());
        }
        let scans: Vec<_> = reports
            .iter()
            .filter_map(|event| match event {
                SyncEvent::BlockProcessed {
                    height,
                    scan,
                    ..
                } => Some((*height, *scan)),
                _ => None,
            })
            .collect();
        assert_eq!(scans, [(30, old_scan), (50, old_scan)], "the re-application is the scan's");

        filters_manager.reset_for_rescan();
        filters_manager.active_batches.insert(0, scan_batch(&key_50, &block_50));
        let asks = filters_manager.try_process_batch().await.unwrap();
        let new_ask = asks
            .iter()
            .find(|event| matches!(event, SyncEvent::BlocksNeeded { .. }))
            .expect("the new scan asks for block 50");
        let awaited = Some(BTreeSet::from([MOCK_WALLET_ID]));
        assert_eq!(filters_manager.tracker.awaiting(key_50.hash()), awaited);
        for report in &reports {
            filters_manager.handle_sync_event(report, &network).await.unwrap();
        }
        assert_eq!(
            filters_manager.tracker.awaiting(key_50.hash()),
            awaited,
            "the re-application leaves the new ask waiting"
        );

        for report in blocks_manager.handle_sync_event(new_ask, &network).await.unwrap() {
            assert!(
                matches!(report, SyncEvent::BlockProcessed { height: 50, scan, .. } if scan == filters_manager.scan)
            );
            filters_manager.handle_sync_event(&report, &network).await.unwrap();
        }
        assert_eq!(filters_manager.tracker.awaiting(key_50.hash()), None);
        assert!(filters_manager.active_batches.is_empty(), "the batch commits");
        let processed = wallet.read().await.processed_blocks();
        let heights: Vec<u32> = processed.lock().await.iter().map(|(_, height)| *height).collect();
        assert_eq!(heights, vec![30, 50, 50]);
    }

    /// BL-1212: block 50 is stalled from scan 0. After a rescan reset, the new scan asks for
    /// block 50, and the ask joins the stall. The old scan's ask for block 30 is applied only
    /// then: it re-applies the stored block 50 and settles the stall, and that report finishes
    /// the new ask.
    #[tokio::test]
    async fn a_stall_settled_by_a_re_application_from_before_a_rescan_finishes_the_new_ask() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let watched = Address::dummy(Network::Regtest, 66);
        let mut wallet = MockWallet::new();
        wallet.set_addresses(vec![watched.clone()]);
        wallet.set_reapply_heights(30, BTreeSet::from([50]));
        let wallet = Arc::new(RwLock::new(wallet));
        let [block_30, block_50] = [30u32, 50].map(|height| {
            let tx = Transaction::dummy(&watched, 0..0, &[u64::from(height)]);
            HashedBlock::dummy(height, vec![tx]).block().clone()
        });
        let key_30 = FilterMatchKey::new(30, block_30.block_hash());
        let key_50 = FilterMatchKey::new(50, block_50.block_hash());
        {
            let blocks = storage.blocks();
            let mut blocks = blocks.write().await;
            for (height, block) in [(30, &block_30), (50, &block_50)] {
                blocks.store_block(height, HashedBlock::from(block)).await.unwrap();
            }
        }

        let mut filters_manager = FiltersManager::new(
            Arc::clone(&wallet),
            storage.block_headers(),
            storage.filter_headers(),
            storage.filters(),
        )
        .await
        .unwrap();
        filters_manager.set_state(SyncState::Syncing);
        filters_manager.progress.update_stored_height(99);
        filters_manager.progress.update_filter_header_tip_height(99);
        let mut blocks_manager =
            BlocksManager::new(Arc::clone(&wallet), storage.block_headers(), storage.blocks())
                .await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let scan_batch = |key: &FilterMatchKey, block: &Block| {
            let mut batch =
                FiltersBatch::new(0, 99, HashMap::from([(key.clone(), BlockFilter::dummy(block))]));
            batch.mark_verified();
            batch
        };

        filters_manager.active_batches.insert(0, scan_batch(&key_30, &block_30));
        let old_asks = filters_manager.try_process_batch().await.unwrap();
        filters_manager.reset_for_rescan();
        filters_manager.active_batches.insert(0, scan_batch(&key_50, &block_50));
        let new_asks = filters_manager.try_process_batch().await.unwrap();
        blocks_manager.stall_from(50, block_50.block_hash(), 0);
        let mut reports = Vec::new();
        for ask in new_asks.iter().chain(&old_asks) {
            reports.extend(blocks_manager.handle_sync_event(ask, &network).await.unwrap());
        }
        let scans: Vec<_> = reports
            .iter()
            .filter_map(|event| match event {
                SyncEvent::BlockProcessed {
                    height,
                    scan,
                    ..
                } => Some((*height, *scan)),
                _ => None,
            })
            .collect();
        assert_eq!(scans, [(30, 0), (50, 1)], "the settled stall gives block 50 the new scan");

        for report in &reports {
            filters_manager.handle_sync_event(report, &network).await.unwrap();
        }
        assert_eq!(filters_manager.tracker.awaiting(key_50.hash()), None, "the new ask finishes");
        assert!(filters_manager.active_batches.is_empty(), "the batch commits");
        let processed = wallet.read().await.processed_blocks();
        let heights: Vec<u32> = processed.lock().await.iter().map(|(_, height)| *height).collect();
        assert_eq!(heights, vec![30, 50]);
    }

    type T6Blocks = BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, MockWallet>;

    /// T6's rig: batch 0..99 matches blocks 50 and 70 for a wallet that, applying block 30,
    /// re-applies block 50. Block 70 is stored; block 50 has only its header stored.
    struct T6Rig {
        _storage: DiskStorageManager,
        wallet: Arc<RwLock<MockWallet>>,
        filters: TestFiltersManager,
        blocks: T6Blocks,
        inbound: crate::network::Subscription,
        mock: Arc<MockNetworkManager>,
        network: Arc<dyn NetworkManager>,
        block_50: Block,
        key_50: FilterMatchKey,
    }

    impl T6Rig {
        async fn new() -> Self {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            let watched = Address::dummy(Network::Regtest, 63);
            let mut wallet = MockWallet::new();
            wallet.set_addresses(vec![watched.clone()]);
            wallet.set_reapply_heights(30, BTreeSet::from([50]));
            let wallet = Arc::new(RwLock::new(wallet));
            let [block_50, block_70] = [50u8, 70].map(|h| {
                let tx = Transaction::dummy_coinbase(&watched, u64::from(h));
                HashedBlock::dummy(u32::from(h), vec![tx]).block().clone()
            });
            let key_50 = FilterMatchKey::new(50, block_50.block_hash());
            let matched = HashMap::from([
                (key_50.clone(), BlockFilter::dummy(&block_50)),
                (FilterMatchKey::new(70, block_70.block_hash()), BlockFilter::dummy(&block_70)),
            ]);
            let header_50 = HashedBlockHeader::from(block_50.header);
            let headers = storage.block_headers();
            headers.write().await.store_headers_at_height(&[header_50], 50).await.unwrap();
            let blocks = storage.blocks();
            blocks.write().await.store_block(70, HashedBlock::from(&block_70)).await.unwrap();

            let mut filters = FiltersManager::new(
                Arc::clone(&wallet),
                storage.block_headers(),
                storage.filter_headers(),
                storage.filters(),
            )
            .await
            .unwrap();
            filters.set_state(SyncState::Syncing);
            let mut batch = FiltersBatch::new(0, 99, matched);
            batch.mark_verified();
            filters.active_batches.insert(0, batch);
            filters.progress.update_stored_height(99);
            filters.progress.update_filter_header_tip_height(99);
            let mut blocks =
                BlocksManager::new(Arc::clone(&wallet), storage.block_headers(), storage.blocks())
                    .await;
            let mock = Arc::new(MockNetworkManager::new());
            let network: Arc<dyn NetworkManager> = mock.clone();
            mock.set_connected(7);
            let inbound = blocks.subscription(&network).await.unwrap();
            Self {
                inbound,
                _storage: storage,
                wallet,
                filters,
                blocks,
                mock,
                network,
                block_50,
                key_50,
            }
        }

        /// The filters manager scans the batch, and the blocks manager takes what it asks.
        async fn scan(&mut self) -> Vec<SyncEvent> {
            let mut events = Vec::new();
            for event in self.filters.try_process_batch().await.unwrap() {
                events.extend(self.blocks.handle_sync_event(&event, &self.network).await.unwrap());
            }
            events
        }

        /// The filters manager takes the blocks manager's `events`, then tries to commit.
        async fn settle(&mut self, events: &[SyncEvent]) {
            for event in events {
                for event in self.filters.handle_sync_event(event, &self.network).await.unwrap() {
                    self.blocks.handle_sync_event(&event, &self.network).await.unwrap();
                }
            }
            self.filters.try_process_batch().await.unwrap();
        }

        /// The requests sent for block 50.
        async fn asked_for_50(&self) -> usize {
            let hash = self.block_50.block_hash();
            let sent = self.mock.sent_messages().await;
            sent.iter()
                .filter(|msg| {
                    matches!(msg, NetworkMessage::GetData(inv) if inv == &[Inventory::Block(hash)])
                })
                .count()
        }

        async fn applied_heights(&self) -> Vec<u32> {
            let processed = self.wallet.read().await.processed_blocks();
            let heights = processed.lock().await.iter().map(|(_, height)| *height).collect();
            heights
        }
    }

    /// DEC-2515: a copy from a peer is never counted. Six invalid copies of block 50 from six
    /// peers each ban their sender and ask for it again, and none leaves it or gives an error or
    /// a `ManagerError`. The valid copy after them applies, and the batch commits.
    #[tokio::test]
    async fn invalid_peer_copies_never_leave_a_block_and_a_valid_one_commits() {
        let mut rig = T6Rig::new().await;
        let mut events = rig.scan().await;
        assert_eq!(rig.asked_for_50().await, 1);
        let invalid = Block {
            header: rig.block_50.header,
            txdata: vec![],
        };
        for peer in 0..6 {
            let msg = NetworkMessage::Block(invalid.clone()).into();
            let peer = crate::test_utils::test_socket_address(peer);
            let out = rig
                .blocks
                .handle_message(crate::network::PeerRef::mock(peer, 1), msg, &rig.network)
                .await;
            assert!(out.as_ref().is_ok_and(Vec::is_empty), "{out:?}");
        }
        assert_eq!(rig.asked_for_50().await, 7, "every invalid copy asks for it again");
        assert_eq!(rig.mock.banned_peers().await.len(), 6, "every sender is banned");
        assert_eq!(rig.applied_heights().await, Vec::<u32>::new(), "block 70 waits on 50");

        let valid = NetworkMessage::Block(rig.block_50.clone()).into();
        let peer = crate::test_utils::test_socket_address(6);
        events.extend(
            rig.blocks
                .handle_message(crate::network::PeerRef::mock(peer, 1), valid, &rig.network)
                .await
                .unwrap(),
        );
        let errors = events.iter().filter(|e| matches!(e, SyncEvent::ManagerError { .. }));
        assert_eq!(errors.count(), 0, "no bound ManagerError");
        assert_eq!(rig.applied_heights().await, vec![50, 70]);
        rig.settle(&events).await;
        assert!(rig.filters.active_batches.is_empty(), "the batch commits");
        assert_eq!(rig.wallet.read().await.synced_height(), 99);
    }

    /// Before the retry deadline, a scan matching block 50 leaves its batch pending
    /// and the wallet below it even though block 70 has already applied.
    #[tokio::test]
    async fn a_block_left_after_three_tries_keeps_the_wallet_below_it() {
        let mut rig = T6Rig::new().await;
        let block_50 = HashedBlock::from(&rig.block_50);
        let mut errors = 0;
        for _ in 0..4 {
            let parent = (HashedBlock::dummy(30, vec![]), 30);
            let events =
                reapply_round(&mut rig.blocks, &rig.mock, &mut rig.inbound, parent, &block_50)
                    .await;
            errors += manager_errors(&events);
        }
        assert_eq!(errors, 1, "the fourth try leaves block 50");
        assert_eq!(rig.asked_for_50().await, 3);

        let events = rig.scan().await;
        rig.settle(&events).await;
        assert_eq!(rig.asked_for_50().await, 3, "the scan does not ask for block 50");
        let batch = rig.filters.active_batches.get(&0).expect("the batch does not commit");
        assert_eq!(batch.pending_blocks(), 1, "block 50 is still pending");
        assert!(rig.wallet.read().await.synced_height() < 50, "the wallet stays below block 50");
        assert_eq!(rig.applied_heights().await.last(), Some(&70));
        let again = SyncEvent::BlocksNeeded {
            blocks: BTreeMap::from([(rig.key_50.clone(), BTreeSet::from([MOCK_WALLET_ID]))]),
            scan: rig.filters.scan,
        };
        rig.blocks.handle_sync_event(&again, &rig.network).await.unwrap();
        assert_eq!(rig.asked_for_50().await, 3, "a repeat match cannot start the retry early");
    }

    impl T6Rig {
        async fn missing_50(&mut self) -> Vec<SyncEvent> {
            let parent = (HashedBlock::dummy(30, vec![]), 30);
            let wanted = HashedBlock::from(&self.block_50);
            reapply_round(&mut self.blocks, &self.mock, &mut self.inbound, parent, &wanted).await
        }

        async fn stalled() -> Self {
            let mut rig = Self::new().await;
            rig.mock.set_connected(1);
            for _ in 0..3 {
                assert_eq!(manager_errors(&rig.missing_50().await), 0);
            }
            assert_eq!(manager_errors(&rig.missing_50().await), 1);
            let events = rig.scan().await;
            rig.settle(&events).await;
            assert_eq!(rig.asked_for_50().await, 3);
            assert_eq!(rig.filters.active_batches[&0].pending_blocks(), 1);
            assert!(rig.wallet.read().await.synced_height() < 50);
            rig
        }

        async fn retry(&mut self) {
            tokio::time::advance(Duration::from_millis(29_999)).await;
            self.blocks.tick(&self.network).await.unwrap();
            assert_eq!(self.asked_for_50().await, 3);
            tokio::time::advance(Duration::from_millis(1)).await;
            self.blocks.tick(&self.network).await.unwrap();
        }

        fn stall(&self) -> Option<u32> {
            let SyncManagerProgress::Blocks(progress) = self.blocks.progress() else {
                panic!("expected blocks progress");
            };
            progress.stalled_height()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_storage_stall_reports_the_block_height() {
        let rig = T6Rig::stalled().await;
        assert_eq!(rig.stall(), Some(50), "progress must name the stalled height");
    }

    #[tokio::test(start_paused = true)]
    async fn a_storage_retry_applies_the_block_and_commits_its_batch() {
        let mut rig = T6Rig::stalled().await;
        rig.retry().await;
        assert_eq!(rig.blocks.state(), SyncState::Syncing);
        assert_eq!(rig.asked_for_50().await, 4, "the deadline must start a second round");
        assert!(rig.wallet.read().await.synced_height() < 50);
        let msg = NetworkMessage::Block(rig.block_50.clone());
        let reply = rig.mock.capped_reply(&mut rig.inbound, msg).await;
        let events = rig.blocks.handle_capped(reply, &rig.network).await.unwrap();
        assert_eq!(rig.applied_heights().await.last(), Some(&50));
        rig.settle(&events).await;
        assert!(rig.filters.active_batches.is_empty());
        assert_eq!(rig.filters.progress.committed_height(), 99);
        assert_eq!(rig.wallet.read().await.synced_height(), 99);
        assert_eq!(rig.blocks.state(), SyncState::Synced);
        assert_eq!(rig.stall(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_storage_stall_ends_the_retries() {
        let mut rig = T6Rig::stalled().await;
        rig.retry().await;
        for count in 4..=6 {
            assert_eq!(manager_errors(&rig.missing_50().await), 0);
            assert_eq!(rig.asked_for_50().await, count, "the second round must allow ask {count}");
        }
        assert_eq!(manager_errors(&rig.missing_50().await), 1);
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(60)).await;
            rig.blocks.tick(&rig.network).await.unwrap();
            assert_eq!(manager_errors(&rig.missing_50().await), 0);
        }
        assert_eq!(rig.asked_for_50().await, 6);
        assert_eq!(rig.mock.capped_requests_in_play(), 0);
        assert_eq!(rig.stall(), Some(50));
    }

    #[tokio::test(start_paused = true)]
    async fn a_storage_retry_reports_both_waiting_wallets_and_commits_the_batch() {
        apply_for_both_waiting_wallets(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_local_reapply_clears_the_stall_and_reports_both_waiting_wallets() {
        apply_for_both_waiting_wallets(true).await;
    }

    async fn apply_for_both_waiting_wallets(recover_locally: bool) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let watched = Address::dummy(Network::Regtest, 63);
        let ids = BTreeSet::from([MOCK_WALLET_ID, [1; 32]]);
        let mut multi = MultiMockWallet::new();
        for &id in &ids {
            multi.insert_wallet(
                id,
                MockWalletState {
                    addresses: vec![watched.clone()],
                    ..Default::default()
                },
            );
        }
        let processed = multi.processed();
        let wallet = Arc::new(RwLock::new(multi));
        let mut blocks =
            BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks()).await;
        let mut filters = create_multi_test_manager(wallet.clone()).await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = blocks.subscription(&network).await.unwrap();
        let tx = Transaction::dummy_coinbase(&watched, 50);
        let block = HashedBlock::dummy(50, vec![tx]);
        let header = HashedBlockHeader::from(block.block().header);
        storage.block_headers().write().await.store_headers_at_height(&[header], 50).await.unwrap();
        let msg = NetworkMessage::Block(block.block().clone());
        for _ in 0..3 {
            assert!(blocks.reapply_for_wallet(50, MOCK_WALLET_ID).await.is_empty());
            blocks.tick(&network).await.unwrap();
            let reply = mock.capped_reply(&mut sub, msg.clone()).await;
            blocks.handle_capped(reply, &network).await.unwrap();
            storage.blocks().write().await.truncate_above(49).await.unwrap();
        }
        assert_eq!(manager_errors(&blocks.reapply_for_wallet(50, MOCK_WALLET_ID).await), 1);
        processed.lock().await.clear();

        let key = FilterMatchKey::new(50, *block.hash());
        let matched = HashMap::from([(key.clone(), BlockFilter::dummy(block.block()))]);
        let mut batch = FiltersBatch::new(0, 99, matched);
        batch.mark_verified();
        filters.active_batches.insert(0, batch);
        filters.progress.update_stored_height(99);
        filters.progress.update_filter_header_tip_height(99);
        filters.set_state(SyncState::Syncing);
        let needs = filters.try_process_batch().await.unwrap();
        assert!(
            matches!(needs.as_slice(), [SyncEvent::BlocksNeeded { blocks, .. }] if blocks.get(&key) == Some(&ids))
        );
        blocks.handle_sync_event(&needs[0], &network).await.unwrap();
        assert_eq!(filters.active_batches[&0].pending_blocks(), 1);
        assert_eq!(mock.sent_messages().await.len(), 3);

        let reports = if recover_locally {
            storage.blocks().write().await.store_block(50, block.clone()).await.unwrap();
            let reports = tokio::select! {
                reports = blocks.reapply_for_wallet(50, MOCK_WALLET_ID) => reports,
                _ = async {
                    while processed.lock().await.len() <= ids.len() {
                        tokio::task::yield_now().await;
                    }
                } => panic!("a local re-apply must visit each waiting wallet only once"),
            };
            let SyncManagerProgress::Blocks(progress) = blocks.progress() else {
                panic!("expected blocks progress");
            };
            assert_eq!(progress.stalled_height(), None);
            assert_eq!(mock.sent_messages().await.len(), 3);
            assert_eq!(reports.len(), 2);
            for (report, &id) in reports.iter().zip(&ids) {
                assert!(
                    matches!(report, SyncEvent::BlockProcessed { wallets, height: 50, .. } if wallets == &BTreeSet::from([id]))
                );
            }
            reports
        } else {
            tokio::time::advance(Duration::from_secs(30)).await;
            blocks.tick(&network).await.unwrap();
            assert_eq!(mock.sent_messages().await.len(), 4, "both wallets need one shared retry");
            let reply = mock.capped_reply(&mut sub, msg).await;
            let reports = blocks.handle_capped(reply, &network).await.unwrap();
            assert!(
                matches!(reports.as_slice(), [SyncEvent::BlockProcessed { wallets, height: 50, .. }] if wallets == &ids)
            );
            reports
        };
        let expected: Vec<_> = ids.iter().map(|&id| (id, *block.hash(), 50)).collect();
        assert_eq!(*processed.lock().await, expected);
        for report in &reports {
            filters.handle_sync_event(report, &network).await.unwrap();
        }
        assert!(filters.active_batches.is_empty());
        assert_eq!(filters.progress.committed_height(), 99);
        for id in ids {
            assert_eq!(wallet.read().await.wallet_synced_height(&id), 99);
        }
    }

    /// New scripts are matched against the lowest batch while their
    /// `BlockProcessed` is handled, and against the other batches on the next
    /// tick. An in-flight block is not requested again for a wallet it is
    /// already queued for, since the queued pass sees the new scripts. It is
    /// still requested for a wallet not yet queued.
    #[tokio::test]
    async fn test_new_scripts_request_the_lowest_batch_first() {
        let wallet_a: WalletId = [0x1A; 32];
        let wallet_b: WalletId = [0x1B; 32];
        let watched = Address::dummy(Network::Regtest, 51);
        let derived = Address::dummy(Network::Regtest, 52);

        let mut multi = MultiMockWallet::new();
        multi.insert_wallet(
            wallet_a,
            MockWalletState {
                addresses: vec![watched.clone()],
                ..MockWalletState::default()
            },
        );
        multi.insert_wallet(wallet_b, MockWalletState::default());
        let mut manager = create_multi_test_manager(Arc::new(RwLock::new(multi))).await;
        manager.set_state(SyncState::Syncing);
        manager.progress.update_stored_height(199);
        manager.progress.update_filter_header_tip_height(199);

        // Block 40 pays the watched address and the one derived below. Block
        // 140, in the next batch, pays only the derived one.
        let block_40 = Block::dummy(
            40,
            vec![
                Transaction::dummy(&watched, 0..0, &[40]),
                Transaction::dummy(&derived, 0..0, &[41]),
            ],
        );
        let key_40 = FilterMatchKey::new(40, block_40.block_hash());
        let (key_140, filter_140) = filter_for_address(140, &derived);
        let filter_40 = BlockFilter::dummy(&block_40);
        let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_40.clone(), filter_40)]));
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        let mut batch = FiltersBatch::new(100, 199, HashMap::from([(key_140.clone(), filter_140)]));
        batch.mark_verified();
        manager.active_batches.insert(100, batch);

        let events = manager.scan_batch(0).await.unwrap();
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::BlocksNeeded { blocks, .. }] if blocks.get(&key_40) == Some(&BTreeSet::from([wallet_a]))
        ));
        assert!(manager.scan_batch(100).await.unwrap().is_empty());

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let requested = |events: &[SyncEvent], key: &FilterMatchKey| {
            events.iter().find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => blocks.get(key).cloned(),
                _ => None,
            })
        };
        let block_20 = Header::dummy(20).block_hash();
        let scan = manager.scan;
        let report = |wallet_id: WalletId| SyncEvent::BlockProcessed {
            block_hash: block_20,
            height: 20,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::from([(wallet_id, vec![derived.script_pubkey()])]),
            confirmed_txids: vec![],
            scan,
        };

        // Block 20 derived the script for wallet A while block 40 was queued
        // for A: nothing is requested from the lowest batch, and block 140
        // waits for the tick.
        let events = manager.handle_sync_event(&report(wallet_a), &network).await.unwrap();
        assert_eq!(requested(&events, &key_40), None, "block 40 is already queued for wallet A");
        assert_eq!(requested(&events, &key_140), None);
        let events = manager.tick(&network).await.unwrap();
        assert_eq!(requested(&events, &key_140), Some(BTreeSet::from([wallet_a])));

        // The same script for wallet B adds B to the queued pass of block 40
        // at once, and requests block 140 for B on the next tick.
        let events = manager.handle_sync_event(&report(wallet_b), &network).await.unwrap();
        assert_eq!(requested(&events, &key_40), Some(BTreeSet::from([wallet_b])));
        assert_eq!(requested(&events, &key_140), None);
        let events = manager.tick(&network).await.unwrap();
        assert_eq!(requested(&events, &key_140), Some(BTreeSet::from([wallet_b])));
        assert!(manager.tick(&network).await.unwrap().is_empty());

        // Each block is counted once, however often a rescan matched it.
        assert_eq!(manager.active_batches.get(&0).unwrap().pending_blocks(), 1);
        assert_eq!(manager.active_batches.get(&100).unwrap().pending_blocks(), 1);
    }

    /// `scan_batch` `AlreadyProcessed` path: when every candidate wallet has
    /// already had this block processed, the block is skipped (no
    /// `BlocksNeeded`).
    #[tokio::test]
    async fn test_scan_batch_already_processed_is_skipped() {
        let wallet_id: WalletId = [0xEE; 32];
        let address = dashcore::Address::dummy(Network::Regtest, 8);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_id,
                MockWalletState {
                    addresses: vec![address.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        let (key_40, f_40) = filter_for_address(40, &address);
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        filters.insert(key_40.clone(), f_40);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        // Pre-record processing for the only candidate wallet so the residual
        // is empty and `tracker.track` returns `AlreadyProcessed`.
        manager.tracker.record_processed(40, *key_40.hash(), &BTreeSet::from([wallet_id]));

        let events = manager.scan_batch(0).await.unwrap();
        let has_blocks_needed = events.iter().any(|e| matches!(e, SyncEvent::BlocksNeeded { .. }));
        assert!(!has_blocks_needed, "AlreadyProcessed must not emit BlocksNeeded");
    }

    /// `scan_batch` for a wallet added at runtime whose address matches a
    /// block already processed for another wallet must re-emit `BlocksNeeded`
    /// with only the late wallet in the attribution set so the block reloads
    /// from storage and applies for the late wallet without disturbing the
    /// already-processed one.
    #[tokio::test]
    async fn test_scan_batch_late_wallet_recovers_already_processed_block() {
        let early: WalletId = [0xE1; 32];
        let late: WalletId = [0xE2; 32];
        let address = dashcore::Address::dummy(Network::Regtest, 9);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                early,
                MockWalletState {
                    addresses: vec![address.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
            w.insert_wallet(
                late,
                MockWalletState {
                    addresses: vec![address.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        let (key_40, f_40) = filter_for_address(40, &address);
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        filters.insert(key_40.clone(), f_40);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        // The early wallet has already had this block applied. The late
        // wallet has not. Both wallets' addresses match the filter at 40.
        manager.tracker.record_processed(40, *key_40.hash(), &BTreeSet::from([early]));

        let events = manager.scan_batch(0).await.unwrap();
        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("late wallet must trigger a BlocksNeeded re-emit");
        let attribution = blocks.get(&key_40).expect("entry for the recovered block");
        assert!(attribution.contains(&late), "late wallet must receive the block");
        assert!(
            !attribution.contains(&early),
            "early wallet was already processed for this block, must be excluded"
        );
    }

    /// `try_commit_batches` prunes `processed_blocks_per_wallet` entries at
    /// or below the new committed_height, since they cannot be reached again
    /// without `reset_for_rescan` wiping the map outright.
    #[tokio::test]
    async fn test_commit_prunes_processed_blocks_per_wallet() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        let wallet_id: WalletId = [0xFA; 32];
        let hash_in = dashcore::block::Header::dummy(0).block_hash();
        let hash_out = dashcore::block::Header::dummy(1).block_hash();
        let key_in = FilterMatchKey::new(2500, hash_in);
        let key_out = FilterMatchKey::new(7500, hash_out);
        manager.tracker.record_processed(2500, hash_in, &BTreeSet::from([wallet_id]));
        manager.tracker.record_processed(7500, hash_out, &BTreeSet::from([wallet_id]));

        // Batch 0..=4999 is ready to commit; pruning drops the 2500 entry but
        // keeps the 7500 entry which sits above the new committed_height.
        let mut batch = FiltersBatch::new(0, 4999, HashMap::new());
        batch.set_pending_blocks(0);
        batch.mark_scanned();
        manager.active_batches.insert(0, batch);

        manager.try_commit_batches().await.unwrap();

        assert_eq!(manager.progress.committed_height(), 4999);
        // The 2500 record is gone: a fresh `track` for the same wallet
        // re-tracks the block instead of returning `AlreadyProcessed`.
        assert!(matches!(
            manager.tracker.track(&key_in, 0, BTreeSet::from([wallet_id])),
            BlockTrackResult::NewlyTracked { .. }
        ));
        // The 7500 record survives above the committed height.
        assert_eq!(
            manager.tracker.track(&key_out, 0, BTreeSet::from([wallet_id])),
            BlockTrackResult::AlreadyProcessed
        );
    }

    /// `tick` rescan with a wallet that has a non-zero `synced_height`: the
    /// batch must start at `synced_height + 1`, not at genesis.
    #[tokio::test]
    async fn test_tick_rescans_from_wallet_synced_height_not_genesis() {
        let mut manager = create_test_manager().await;

        // Wallet sits at synced_height=150, manager committed at 300, so
        // the wallet falls behind and the rescan trigger fires.
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 150);
        manager.set_state(SyncState::Synced);
        manager.progress.update_committed_height(300);
        manager.progress.update_stored_height(300);
        manager.progress.update_filter_header_tip_height(300);
        manager.progress.update_target_height(300);

        // Headers must exist in storage so start_download can resolve them.
        let headers = dashcore::block::Header::dummy_batch(0..301);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub_filters = manager.subscription(&requests).await.unwrap();
        let _ = manager.tick(&requests).await.unwrap();

        // Batch must start at 151, not at 0.
        assert!(manager.active_batches.contains_key(&151));
        assert!(!manager.active_batches.contains_key(&0));
    }

    /// scan_batch's union-then-attribute pass must not falsely attribute a
    /// block to a wallet whose own address does not actually match the
    /// filter, even if the union pass picked up the block.
    #[tokio::test]
    async fn test_scan_batch_attribution_excludes_non_matching_wallet() {
        let wallet_a: WalletId = [0xAA; 32];
        let wallet_b: WalletId = [0xBB; 32];
        let address_a = dashcore::Address::dummy(Network::Regtest, 31);
        let address_b = dashcore::Address::dummy(Network::Regtest, 32);

        let multi = MultiMockWallet::new();
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(
                wallet_a,
                MockWalletState {
                    addresses: vec![address_a.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
            w.insert_wallet(
                wallet_b,
                MockWalletState {
                    addresses: vec![address_b.clone()],
                    synced_height: 0,
                    last_processed_height: 0,
                    account_generation: 0,
                },
            );
        }
        let mut manager = create_multi_test_manager(multi).await;
        manager.set_state(SyncState::Syncing);

        // Filter at height 40 only matches address_a. address_b is in the
        // union but does not match this specific filter, so the attribution
        // pass must exclude wallet_b.
        let (key_40, f_40) = filter_for_address(40, &address_a);
        let mut filters: HashMap<FilterMatchKey, BlockFilter> = HashMap::new();
        filters.insert(key_40.clone(), f_40);

        let mut batch = FiltersBatch::new(0, 99, filters);
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);

        let events = manager.scan_batch(0).await.unwrap();
        let blocks = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event");
        let attribution = blocks.get(&key_40).expect("entry for the matching block");
        assert!(attribution.contains(&wallet_a));
        assert!(!attribution.contains(&wallet_b));
    }

    #[tokio::test]
    async fn test_batch_commit_order_preserved() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        // Create two batches, both ready to commit
        let mut batch1 = FiltersBatch::new(0, 4999, HashMap::new());
        batch1.set_pending_blocks(0);
        batch1.mark_scanned();

        let mut batch2 = FiltersBatch::new(5000, 9999, HashMap::new());
        batch2.set_pending_blocks(0);
        batch2.mark_scanned();

        manager.active_batches.insert(5000, batch2); // Insert higher one first
        manager.active_batches.insert(0, batch1);

        // Commit should commit both in order
        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.active_batches.len(), 0);
        assert_eq!(manager.progress.committed_height(), 9999); // Both committed
    }

    #[tokio::test]
    async fn test_blocks_remaining_tracks_batch() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);

        let wallet: WalletId = [1; 32];
        let hash1 = dashcore::block::Header::dummy(0).block_hash();
        let hash2 = dashcore::block::Header::dummy(1).block_hash();

        // Track blocks from two different batches.
        manager.tracker.track(&FilterMatchKey::new(100, hash1), 0, BTreeSet::from([wallet]));
        manager.tracker.track(&FilterMatchKey::new(5100, hash2), 5000, BTreeSet::from([wallet]));

        // Each block round-trips its (height, batch_start) on `finish_in_flight`.
        assert_eq!(
            manager.tracker.finish_in_flight(&hash1, &BTreeSet::from([wallet])),
            Some((100, 0))
        );
        assert_eq!(
            manager.tracker.finish_in_flight(&hash2, &BTreeSet::from([wallet])),
            Some((5100, 5000))
        );
    }

    #[tokio::test]
    async fn test_track_block_match_per_wallet_residual() {
        let mut manager = create_test_manager().await;
        let hash = dashcore::block::Header::dummy(0).block_hash();
        let key = FilterMatchKey::new(100, hash);
        let wallet_a: WalletId = [0xA1; 32];
        let wallet_b: WalletId = [0xB2; 32];

        // First match for {A}: nothing tracked yet, helper records the block.
        assert_eq!(
            manager.tracker.track(&key, 0, BTreeSet::from([wallet_a])),
            BlockTrackResult::NewlyTracked {
                wallets: BTreeSet::from([wallet_a])
            }
        );

        // Second match for {A} while still in flight: residual is {A} (no
        // processing has been recorded yet), so InFlight re-emits to merge
        // late-arriving wallet ids into the pipeline's pending set.
        assert_eq!(
            manager.tracker.track(&key, 0, BTreeSet::from([wallet_a])),
            BlockTrackResult::InFlight {
                wallets: BTreeSet::from([wallet_a])
            }
        );

        // Block is delivered and processed for {A}. Round-trip the (height,
        // batch_start) tuple while removing the in-flight entry, then record
        // the processing.
        assert_eq!(
            manager.tracker.finish_in_flight(&hash, &BTreeSet::from([wallet_a])),
            Some((100, 0))
        );
        manager.tracker.record_processed(100, hash, &BTreeSet::from([wallet_a]));

        // Late-added wallet B's filter matches the same block. A is already
        // processed, B is not — residual is {B} and it gets re-queued via
        // NewlyTracked so the block reloads from storage and applies for B
        // only.
        assert_eq!(
            manager.tracker.track(&key, 5000, BTreeSet::from([wallet_a, wallet_b])),
            BlockTrackResult::NewlyTracked {
                wallets: BTreeSet::from([wallet_b])
            }
        );
        assert_eq!(
            manager.tracker.finish_in_flight(&hash, &BTreeSet::from([wallet_b])),
            Some((100, 5000))
        );

        // After B is also processed, a third match including only A and B
        // returns AlreadyProcessed since both are covered.
        manager.tracker.record_processed(100, hash, &BTreeSet::from([wallet_b]));
        assert_eq!(
            manager.tracker.track(&key, 5000, BTreeSet::from([wallet_a, wallet_b])),
            BlockTrackResult::AlreadyProcessed
        );
        assert!(manager.tracker.finish_in_flight(&hash, &BTreeSet::from([wallet_b])).is_none());
    }

    #[tokio::test]
    async fn test_is_idle() {
        let mut manager = create_test_manager().await;
        let hash = dashcore::block::Header::dummy(0).block_hash();
        let key = FilterMatchKey::new(100, hash);
        let wallet_id: WalletId = [0xCC; 32];

        // Fresh manager is idle
        assert!(manager.is_idle());

        // Test each involved field separately
        manager.active_batches.insert(0, FiltersBatch::new(0, 999, HashMap::new()));
        assert!(!manager.is_idle());
        manager.active_batches.clear();

        manager.tracker.track(&key, 0, BTreeSet::from([wallet_id]));
        assert!(!manager.is_idle());
        manager.tracker.clear();

        manager.tracker.record_processed(100, hash, &BTreeSet::from([wallet_id]));
        assert!(!manager.is_idle());
        manager.tracker.clear();

        manager.pending_batches.insert(FiltersBatch::new(0, 999, HashMap::new()));
        assert!(!manager.is_idle());
        manager.pending_batches.clear();

        manager.filter_pipeline.init(0, 999);
        assert!(!manager.is_idle());
        manager.filter_pipeline = FiltersPipeline::new();

        // Populate all fields, then reset_for_rescan restores idleness
        manager.active_batches.insert(0, FiltersBatch::new(0, 999, HashMap::new()));
        manager.tracker.track(&key, 0, BTreeSet::from([wallet_id]));
        manager.tracker.record_processed(100, hash, &BTreeSet::from([wallet_id]));
        manager.pending_batches.insert(FiltersBatch::new(1000, 1999, HashMap::new()));
        manager.filter_pipeline.init(2000, 2999);
        assert!(!manager.is_idle());

        manager.reset_for_rescan();
        assert!(manager.is_idle());
    }

    /// Proves a batch with no filters still marks the scripts tested, so
    /// reconciliation does not hand it the same set on every commit attempt.
    #[tokio::test]
    async fn test_rescan_of_an_empty_batch_still_marks_scripts_tested() {
        use crate::sync::filters::batch::FiltersBatch;

        let mut manager = create_test_manager().await;
        manager.active_batches.insert(0, FiltersBatch::new(0, 99, HashMap::new()));

        let wallet_id: WalletId = [5; 32];
        let script = Address::dummy(Network::Testnet, 21).script_pubkey();
        let scripts = HashMap::from([(
            wallet_id,
            DerivedScripts::from([(0, HashSet::from([script.clone()]))]),
        )]);

        let events = manager.rescan_batch(0, &scripts).await.unwrap();
        assert!(events.is_empty(), "an empty batch cannot match anything");

        let batch = manager.active_batches.get(&0).unwrap();
        assert_eq!(
            batch.untested(&wallet_id, std::slice::from_ref(&script)).count(),
            0,
            "the script must not come back as untested on the next commit attempt"
        );
    }

    /// Scripts deferred for a batch are matched against it before it commits,
    /// with the pass that derived them. A block applied by a later pass is not
    /// requested again, and the batch waits for the other block.
    #[tokio::test]
    async fn test_commit_rescans_deferred_scripts_with_their_pass() {
        let wallet_id: WalletId = [2; 32];
        let watched = Address::dummy(Network::Testnet, 13);
        let derived = Address::dummy(Network::Testnet, 14);

        let mut multi = MultiMockWallet::new();
        multi.insert_wallet(
            wallet_id,
            MockWalletState {
                addresses: vec![watched.clone()],
                ..MockWalletState::default()
            },
        );
        let mut manager = create_multi_test_manager(Arc::new(RwLock::new(multi))).await;
        manager.set_state(SyncState::Syncing);
        manager.progress.update_stored_height(199);
        manager.progress.update_filter_header_tip_height(199);

        let (key_140, filter_140) = filter_for_address(140, &derived);
        let (key_150, filter_150) = filter_for_address(150, &derived);
        let mut batch = FiltersBatch::new(0, 99, HashMap::new());
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        let filters = HashMap::from([(key_140.clone(), filter_140), (key_150.clone(), filter_150)]);
        let mut batch = FiltersBatch::new(100, 199, filters);
        batch.mark_verified();
        manager.active_batches.insert(100, batch);
        assert!(manager.scan_batch(0).await.unwrap().is_empty());
        assert!(manager.scan_batch(100).await.unwrap().is_empty());

        // The pass of block 20 derives `derived`.
        manager.wallet.write().await.set_scan_addresses(wallet_id, vec![watched, derived.clone()]);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let event = SyncEvent::BlockProcessed {
            block_hash: Header::dummy(20).block_hash(),
            height: 20,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::from([(wallet_id, vec![derived.script_pubkey()])]),
            confirmed_txids: vec![],
            scan: manager.scan,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();
        assert!(events.is_empty(), "the lowest batch has no block paying `derived`");
        // Block 140 was applied by a later pass.
        manager.tracker.record_processed(140, *key_140.hash(), &BTreeSet::from([wallet_id]));

        // Batch 0 commits. Batch 100 matches the deferred script first.
        let events = manager.try_process_batch().await.unwrap();
        let requested: Vec<FilterMatchKey> = events
            .iter()
            .filter_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks.keys().cloned()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(requested, vec![key_150]);
        assert_eq!(manager.progress.committed_height(), 99);
        assert_eq!(manager.active_batches.get(&100).unwrap().pending_blocks(), 1);
    }

    /// Proves a batch scanned with a query missing one address — the shape of
    /// a lost `new_scripts` notification — does not commit until
    /// reconciliation matches that address and finds its block.
    #[tokio::test]
    async fn test_commit_reconciles_scripts_the_batch_was_never_told_about() {
        use crate::sync::filters::batch::FiltersBatch;

        let wallet_id: WalletId = [1; 32];
        let watched = Address::dummy(Network::Testnet, 11);
        let scanned = Address::dummy(Network::Testnet, 12);

        let mut multi = MultiMockWallet::new();
        multi.insert_wallet(
            wallet_id,
            MockWalletState {
                addresses: vec![scanned.clone(), watched.clone()],
                synced_height: 0,
                last_processed_height: 0,
                account_generation: 0,
            },
        );
        // The scan query the batch is given omits `watched`.
        multi.set_scan_addresses(wallet_id, vec![scanned.clone()]);
        let mut manager = create_multi_test_manager(Arc::new(RwLock::new(multi))).await;
        manager.set_state(SyncState::Syncing);

        // One filter, matching only the address the scan does not carry.
        let (key, filter) = filter_for_address(40, &watched);
        let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key.clone(), filter)]));
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        manager.progress.update_stored_height(99);
        manager.progress.update_filter_header_tip_height(99);

        let events = manager.scan_batch(0).await.unwrap();
        assert!(events.is_empty(), "the scan query cannot match what it does not carry");

        // The wallet now watches both, and nothing ever told the batch.
        manager.wallet.write().await.set_scan_addresses(wallet_id, vec![scanned, watched]);

        let events = manager.try_commit_batches().await.unwrap();
        let queued = events.iter().any(|e| match e {
            SyncEvent::BlocksNeeded {
                blocks,
                ..
            } => blocks.contains_key(&key),
            _ => false,
        });
        assert!(queued, "reconciliation must match the untested address before committing");
        assert!(
            manager.active_batches.contains_key(&0),
            "the batch must wait for the block it just found"
        );
    }

    #[tokio::test]
    async fn test_start_download_waits_when_filter_headers_insufficient() {
        let mut manager = create_test_manager().await;
        assert_eq!(manager.state(), SyncState::WaitForEvents);

        // Wallet committed to height 100, so scan_start will be 101
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 100);
        // Filter headers only reached 50, so its below scan_start
        manager.progress.update_filter_header_tip_height(50);
        // Chain tip higher so the Synced early-return is not taken
        manager.progress.update_target_height(1000);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.start_download(&requests).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert!(manager.is_idle());
    }

    #[tokio::test]
    async fn test_start_download_transitions_to_syncing_when_filters_available() {
        let mut manager = create_test_manager().await;
        assert_eq!(manager.state(), SyncState::WaitForEvents);

        // Store headers so send_pending can resolve stop hashes
        let headers = dashcore::block::Header::dummy_batch(0..101);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Filter headers available up to 100, wallet at genesis (scan_start = 0)
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(1000);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub_filters = manager.subscription(&requests).await.unwrap();
        let events = manager.start_download(&requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(!manager.is_idle());
        assert!(events.is_empty());
        // Should have created an initial processing batch spanning scan_start to filter tip
        let batch = manager.active_batches.get(&0).expect("batch at scan_start=0");
        assert_eq!(batch.start_height(), 0);
        assert_eq!(batch.end_height(), 100);
    }

    /// Reproduces #892: filters were only ever stored near a high tip (e.g.
    /// headers previously synced from a checkpoint), and the wallet's scan
    /// start is far below that region. `start_download` must not treat the
    /// stored tip watermark as contiguous coverage from `scan_start`:
    /// preloading `load_filters(scan_start, ..)` would read never-populated
    /// segments (debug abort in `SegmentCache::get_items`, sentinel filter
    /// data in release builds). The unreachable tip-region filters are
    /// discarded and the download restarts from `scan_start`.
    #[tokio::test]
    async fn test_start_download_discards_stored_filters_above_scan_start() {
        let mut manager = create_test_manager().await;

        // Block headers cover the whole range so send_pending can resolve stop hashes.
        let headers = dashcore::block::Header::dummy_batch(0..1001);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Filters were only ever stored near the tip: 900..=1000. The heights
        // below 900 were never populated.
        {
            let mut filter_storage = manager.filter_storage.write().await;
            for height in 900..=1000u32 {
                filter_storage.store_filter(height, &[height as u8; 8]).await.unwrap();
            }
        }
        // Restart shape: `new()` seeds stored_height from the tip watermark.
        manager.progress.update_stored_height(1000);
        manager.progress.update_filter_header_tip_height(1000);
        manager.progress.update_target_height(1000);

        // Wallet committed far below the stored region, so scan_start = 100.
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 99);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let _sub_filters = manager.subscription(&requests).await.unwrap();
        let events = manager.start_download(&requests).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::Syncing);

        // The unreachable tip-region filters were discarded entirely...
        assert_eq!(manager.filter_storage.read().await.filter_tip_height().await.unwrap(), 0);
        assert_eq!(manager.filter_storage.read().await.filter_start_height().await, None);

        // ...nothing was preloaded into the initial batch...
        let batch = manager.active_batches.get(&100).expect("initial batch at scan_start");
        assert!(batch.filters().is_empty());
        assert!(!batch.verified());
        assert!(!batch.scanned());
        assert_eq!(batch.end_height(), 1000);

        // ...scan gating no longer sees the stale tip watermark...
        assert_eq!(manager.progress.stored_height(), 0);

        // ...and both the store cursor and the download restart from
        // scan_start rather than stored_filters_tip + 1.
        assert_eq!(manager.next_batch_to_store, 100);
        match mock.sent_messages().await.first().expect("a filter request must have been sent") {
            NetworkMessage::GetCFilters(gcf) => {
                assert_eq!(gcf.start_height, 100);
            }
            other => panic!("Expected GetCFilters, got {:?}", other),
        }
    }

    /// Counterpart to the sparse-storage case: when the stored filter range
    /// actually reaches down to `scan_start`, the preload happens exactly as
    /// before and nothing is discarded.
    #[tokio::test]
    async fn test_start_download_preloads_when_stored_filters_cover_scan_start() {
        let mut manager = create_test_manager().await;

        let headers = dashcore::block::Header::dummy_batch(0..1001);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Filters stored densely from genesis through the tip.
        {
            let mut filter_storage = manager.filter_storage.write().await;
            for height in 0..=1000u32 {
                filter_storage.store_filter(height, &[height as u8; 8]).await.unwrap();
            }
        }
        manager.progress.update_stored_height(1000);
        manager.progress.update_filter_header_tip_height(1000);
        manager.progress.update_target_height(1000);

        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 99);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        manager.start_download(&requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Syncing);

        // Storage is untouched.
        assert_eq!(manager.filter_storage.read().await.filter_tip_height().await.unwrap(), 1000);
        assert_eq!(manager.filter_storage.read().await.filter_start_height().await, Some(0));

        // The stored range 100..=1000 was preloaded and the batch is verified
        // and scanned immediately.
        let batch = manager.active_batches.get(&100).expect("initial batch at scan_start");
        assert_eq!(batch.filters().len(), 901);
        assert!(batch.verified());
        assert!(batch.scanned());
        assert_eq!(manager.progress.stored_height(), 1000);

        // Nothing left to download: everything through the filter header tip
        // is already stored.
        assert_eq!(manager.next_batch_to_store, 1001);
        assert!(mock.sent_messages().await.is_empty(), "no filter request expected");
    }

    /// Genesis-only storage: a single filter at height 0, scanning from 0.
    /// `filter_tip_height` collapses to 0 for both an empty store and this
    /// one, so gating the preload on `tip > 0` would misread it as empty and
    /// needlessly re-download height 0. The stored start (Some(0)) must drive
    /// the decision: the filter is preloaded and nothing is discarded or
    /// re-requested. Regtest can produce exactly this shape.
    #[tokio::test]
    async fn test_start_download_preloads_genesis_only_stored_filter() {
        let mut manager = create_test_manager().await;

        let headers = dashcore::block::Header::dummy_batch(0..1);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Exactly one filter stored, at height 0.
        manager.filter_storage.write().await.store_filter(0, &[0u8; 8]).await.unwrap();
        assert_eq!(manager.filter_storage.read().await.filter_tip_height().await.unwrap(), 0);
        assert_eq!(manager.filter_storage.read().await.filter_start_height().await, Some(0));

        // Restart shape at the genesis tip.
        manager.progress.update_stored_height(0);
        manager.progress.update_filter_header_tip_height(0);
        manager.progress.update_target_height(0);
        // Wallet at genesis: scan_start = 0.

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        manager.start_download(&requests).await.unwrap();

        // The lone filter was NOT discarded...
        assert_eq!(manager.filter_storage.read().await.filter_tip_height().await.unwrap(), 0);
        assert_eq!(manager.filter_storage.read().await.filter_start_height().await, Some(0));

        // ...it was preloaded into the initial batch, which is verified and
        // scanned since the whole (single-height) range is covered...
        let batch = manager.active_batches.get(&0).expect("initial batch at scan_start");
        assert_eq!(batch.filters().len(), 1);
        assert!(batch.verified());
        assert!(batch.scanned());
        assert_eq!(manager.progress.stored_height(), 0);

        // ...and the download frontier sits above the stored tip, so no
        // filter request goes out for the already-stored genesis height.
        assert_eq!(manager.next_batch_to_store, 1);
        assert!(
            mock.sent_messages().await.is_empty(),
            "no filter request expected for the genesis-only store"
        );
    }

    #[tokio::test]
    async fn test_handle_new_filter_headers_transitions_synced_to_syncing() {
        let mut manager = create_test_manager().await;

        // Simulate fully synced state at height 100
        manager.set_state(SyncState::Synced);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_committed_height(100);
        manager.progress.update_target_height(1000);
        // Pipeline target at 150 with no pending batches, so extend_target(150)
        // is a no-op and send_pending returns immediately (no headers needed)
        manager.filter_pipeline.init(151, 150);
        // The active batch ends at 200, so try_create_lookahead_batches chains
        // its next start off 201, past the filter header tip 150, and the bound
        // stops it before creating any batch or emitting an event.
        manager.active_batches.insert(101, FiltersBatch::new(101, 200, HashMap::new()));

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // New filter headers arrive at 150: committed(100) < tip(150)
        let events = manager.handle_new_filter_headers(150, &requests).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(!manager.is_idle());
    }

    #[tokio::test]
    async fn test_handle_new_filter_headers_synced_restart() {
        let mut manager = create_test_manager().await;

        // Store block headers so start_download can resolve heights
        let headers = dashcore::block::Header::dummy_batch(0..101);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Simulate restart where everything is already synced but state is WaitForEvents.
        // committed == stored == filter_header_tip — start_download detects synced state.
        manager.set_state(SyncState::WaitForEvents);
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 100);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(100);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.handle_new_filter_headers(100, &requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Synced);
        assert!(
            events.iter().any(|e| matches!(
                e,
                SyncEvent::FiltersSyncComplete {
                    tip_height: 100
                }
            )),
            "expected FiltersSyncComplete(100), got {:?}",
            events
        );
        assert!(manager.active_batches.is_empty());
    }

    /// A node that boots already synced takes the `start_download` early
    /// return. That path must still record the scan frontier in
    /// `processing_height`, otherwise the next block creates a lookahead batch
    /// from a stale 0 and reads filters at height 0 that were never stored
    /// (panicking on the empty leading segment).
    #[tokio::test]
    async fn test_handle_new_filter_headers_new_block_starts_at_frontier() {
        let mut manager = create_test_manager().await;

        // Headers cover the synced tip plus the new block. Filter storage is
        // intentionally left empty: with the old behavior the lookahead batch
        // reads from height 0 and trips the empty-segment guard.
        let headers = dashcore::block::Header::dummy_batch(0..102);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        manager.set_state(SyncState::WaitForEvents);
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 100);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(100);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub_filters = manager.subscription(&requests).await.unwrap();

        // Boot already synced: start_download detects the synced state and
        // returns early, but must still advance the scan frontier.
        let events = manager.start_download(&requests).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.iter().any(|e| matches!(
            e,
            SyncEvent::FiltersSyncComplete {
                tip_height: 100
            }
        )));
        assert_eq!(manager.processing_height, 101);

        // A new block extends the chain; the lookahead batch must start at the
        // frontier, not at height 0.
        manager.handle_new_filter_headers(101, &requests).await.unwrap();
        assert!(!manager.active_batches.contains_key(&0));
        assert_eq!(manager.active_batches.keys().next(), Some(&101));
    }

    /// The same predicate mismatch on the OTHER route into `start_download`.
    ///
    /// A filter-header event arriving while the manager sits in `WaitForEvents`
    /// takes `handle_new_filter_headers`, not `start_sync` — and that arm asked
    /// the same subset question. A verified batch waiting in `pending_batches`
    /// with `active_batches` already empty therefore fell through to
    /// `start_download` and its `debug_assert!(is_idle())`.
    #[tokio::test]
    async fn test_new_filter_headers_resumes_when_only_pending_batches_survive() {
        let (mut manager, _headers, _filter) = setup_synced_manager_at_tip().await;

        manager.pending_batches.insert(FiltersBatch::new(0, 99, HashMap::new()));
        assert!(manager.active_batches.is_empty(), "the old predicate says idle");
        assert!(!manager.is_idle(), "the invariant start_download asserts says otherwise");

        manager.set_state(SyncState::WaitForEvents);
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Must extend the target and leave the surviving work alone.
        let events = manager.handle_new_filter_headers(200, &requests).await.unwrap();

        assert!(events.is_empty(), "extending the target emits nothing");
        // `pending_batches` alone does not prove the guard held: `start_download`
        // preserves it too, so a broken guard would reinitialize the pipeline and
        // still leave this at 1. The state and the absence of a fresh active
        // batch are what tell resuming from restarting — and unlike the
        // `debug_assert` inside `start_download`, they still hold in a release
        // build, where that assert is compiled out.
        assert_eq!(
            manager.state(),
            SyncState::WaitForEvents,
            "the arm must return without changing state"
        );
        assert!(
            manager.active_batches.is_empty(),
            "must not start a fresh download over the surviving work"
        );
        assert_eq!(manager.pending_batches.len(), 1, "the surviving batch must not be discarded");
    }

    /// A verified batch waiting in `pending_batches` outlives the last active
    /// one, so a reconnect used to fall through the resume guard — which asked
    /// only about `active_batches` — into `start_download`, whose
    /// `debug_assert!(is_idle())` then aborted the process. It is reachable in
    /// the field: `on_disconnect` preserves this state by design, and a build
    /// with debug assertions on turns the mismatch into a crash rather than a
    /// log line.
    #[tokio::test]
    async fn test_start_sync_resumes_when_only_pending_batches_survive() {
        let (mut manager, _headers, _filter) = setup_synced_manager_at_tip().await;

        // What a disconnect leaves behind after the last active batch finished
        // downloading but before its verified output was processed.
        manager.pending_batches.insert(FiltersBatch::new(0, 99, HashMap::new()));
        assert!(manager.active_batches.is_empty(), "the guard's old predicate says idle");
        assert!(!manager.is_idle(), "the invariant start_download asserts says otherwise");

        manager.set_state(SyncState::WaitingForConnections);
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Must resume rather than start a fresh download over the top of it.
        let events = manager.start_sync(&requests).await.unwrap();

        assert!(events.is_empty(), "resuming emits no SyncStart");
        assert_eq!(manager.state(), SyncState::Syncing);
        // See the sibling test: `start_download` keeps `pending_batches`, so only
        // the absence of a new active batch proves this resumed rather than
        // restarted, and it proves it without relying on a debug assertion.
        assert!(
            manager.active_batches.is_empty(),
            "must not start a fresh download over the surviving work"
        );
        assert_eq!(
            manager.pending_batches.len(),
            1,
            "the surviving batch must not be discarded by the resume"
        );
    }

    /// A fully synced node that reconnects and then sees one new block must
    /// commit it. `start_sync` takes the `stored == committed == tip` branch,
    /// reports `Synced`, and anchors the store and processing cursors at the
    /// frontier; the boundary block's filter header, body, and commit then flow
    /// through to the new tip. If those cursors were left at 0, the boundary
    /// block would create a batch from height 0 and wedge the in-order store
    /// loop so `committed_height` freezes one below tip.
    #[tokio::test]
    async fn test_start_sync_synced_restart_then_boundary_block_commits() {
        let (mut manager, headers, boundary_filter) = setup_synced_manager_at_tip().await;

        // Fully-synced restart: `start_sync` requires `WaitingForConnections`.
        manager.set_state(SyncState::WaitingForConnections);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub_filters = manager.subscription(&requests).await.unwrap();

        // Reconnect: the already-synced branch reports completion and anchors the
        // store/processing cursors at the frontier.
        let events = manager.start_sync(&requests).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.iter().any(|e| matches!(
            e,
            SyncEvent::FiltersSyncComplete {
                tip_height: 100
            }
        )));

        // Block 101's filter header lands: the manager queues its body download
        // and a processing batch starting at the frontier (not at height 0).
        manager
            .handle_sync_event(
                &SyncEvent::FilterHeadersStored {
                    start_height: 101,
                    end_height: 101,
                    tip_height: 101,
                },
                &requests,
            )
            .await
            .unwrap();

        // The peer answers with the boundary filter body over the real path.
        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let cfilter = CFilter {
            filter_type: 0,
            block_hash: headers[101].block_hash(),
            filter: boundary_filter.content.clone(),
        };
        manager
            .answer(
                crate::network::PeerRef::mock(peer, 1),
                NetworkMessage::CFilter(cfilter),
                &requests,
            )
            .await
            .unwrap();

        // A trailing tick drives any residual processing to completion.
        manager.tick(&requests).await.unwrap();

        assert_eq!(manager.progress.committed_height(), 101);
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(manager.active_batches.is_empty());
        assert!(manager.next_batch_to_store > 100);
    }

    /// A wallet whose stored maturity clock lags its own certified checkpoint —
    /// state written by a build that never advanced it — must be lifted at
    /// startup. An already-synced boot commits no batch, so nothing else would
    /// (dashpay/rust-dashcore#995).
    #[tokio::test]
    async fn test_synced_boot_lifts_the_maturity_clock_to_certified_coverage() {
        let (mut manager, _headers, _filter) = setup_synced_manager_at_tip().await;
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 100);
        assert_eq!(manager.wallet.read().await.last_processed_height(), 0);

        manager.set_state(SyncState::WaitingForConnections);
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.start_sync(&requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Synced);
        assert_eq!(manager.wallet.read().await.last_processed_height(), 100);
    }

    /// A node that boots already synced (default `WaitForEvents` state, which
    /// `start_sync` never runs from) must commit a new block that lands after
    /// the initial `FilterHeadersSyncComplete`. That event drives
    /// `start_download`'s early return, which must anchor the store cursor and
    /// park the pipeline at the frontier. Left at their defaults, the next
    /// block makes `extend_target` re-request every filter from height 1 and
    /// wedges the in-order store loop on a `next_batch_to_store` of 0, freezing
    /// `committed_height` one below tip.
    #[tokio::test]
    async fn test_synced_boot_then_boundary_block_commits() {
        boundary_block_commits_from(100).await;
    }

    /// The same for a node booted without a wallet, which got one at the tip since.
    #[tokio::test]
    async fn test_wallet_added_at_the_tip_then_boundary_block_commits() {
        boundary_block_commits_from(0).await;
    }

    async fn boundary_block_commits_from(committed: u32) {
        let (mut manager, headers, boundary_filter) = setup_synced_manager_at_tip().await;
        manager.progress.update_committed_height(committed);

        // Fully-synced boot leaves the manager in its default state.
        assert_eq!(manager.state(), SyncState::WaitForEvents);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let _sub_filters = manager.subscription(&requests).await.unwrap();

        // Filter header sync completing at the stored tip reports Synced via
        // `start_download`'s early return, anchoring the frontier cursors.
        let events = manager
            .handle_sync_event(
                &SyncEvent::FilterHeadersSyncComplete {
                    tip_height: 100,
                },
                &requests,
            )
            .await
            .unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.iter().any(|e| matches!(
            e,
            SyncEvent::FiltersSyncComplete {
                tip_height: 100
            }
        )));
        assert_eq!(manager.next_batch_to_store, 101);

        // Block 101's filter header lands.
        manager
            .handle_sync_event(
                &SyncEvent::FilterHeadersStored {
                    start_height: 101,
                    end_height: 101,
                    tip_height: 101,
                },
                &requests,
            )
            .await
            .unwrap();

        // Only the boundary body may be requested: a pipeline left unparked
        // would re-request every filter from height 1 here.
        for msg in mock.sent_messages().await {
            if let NetworkMessage::GetCFilters(get) = msg {
                assert_eq!(get.start_height, 101, "unexpected filter re-download");
            }
        }

        // The peer answers with the boundary filter body over the real path.
        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let cfilter = CFilter {
            filter_type: 0,
            block_hash: headers[101].block_hash(),
            filter: boundary_filter.content.clone(),
        };
        manager
            .answer(
                crate::network::PeerRef::mock(peer, 1),
                NetworkMessage::CFilter(cfilter),
                &requests,
            )
            .await
            .unwrap();

        // A trailing tick drives any residual processing to completion.
        manager.tick(&requests).await.unwrap();

        assert_eq!(manager.progress.committed_height(), 101);
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(manager.active_batches.is_empty());
    }

    /// A wallet that is added at the tip of a node booted without one completes the sync, and a
    /// later rewind of it is scanned without a new block.
    #[tokio::test]
    async fn a_wallet_added_at_the_tip_after_boot_syncs_and_its_rewind_rescans() {
        let (mut manager, _headers, _filter) = setup_synced_manager_at_tip().await;
        manager.progress.update_committed_height(0);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub_filters = manager.subscription(&network).await.unwrap();

        let complete = SyncEvent::FilterHeadersSyncComplete {
            tip_height: 100,
        };
        let events = manager.handle_sync_event(&complete, &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.iter().any(|e| matches!(
            e,
            SyncEvent::FiltersSyncComplete {
                tip_height: 100
            }
        )));

        manager.wallet.write().await.truncate_above(40).unwrap();
        for _ in 0..3 {
            manager.tick(&network).await.unwrap();
        }
        assert_eq!(manager.wallet.read().await.synced_height(), 100);
        assert_eq!(manager.progress.committed_height(), 100);
    }

    /// An import lowers a wallet between the manager's reads of its birth and of its position.
    #[tokio::test]
    async fn a_wallet_lowered_while_its_heights_are_read_is_scanned() {
        let wallet = Arc::new(RwLock::new(MultiMockWallet::new()));
        wallet.write().await.insert_wallet(MOCK_WALLET_ID, MockWalletState::default());
        wallet.write().await.set_birth_height(MOCK_WALLET_ID, 101);
        let mut manager = create_multi_test_manager(Arc::clone(&wallet)).await;
        seed_anchored_storage(&manager, 1, 99).await;

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.handle_new_filter_headers(100, &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);

        wallet.write().await.set_birth_height(MOCK_WALLET_ID, 1);
        for _ in 0..3 {
            manager.tick(&network).await.unwrap();
        }
        assert_eq!(wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 100);
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// A manager synced at 100 whose filter-header storage holds 101, with no filter-header event
    /// for 101 handled yet, and its network with nothing sent.
    async fn synced_below_the_stored_filter_header_tip(
    ) -> (TestFiltersManager, Arc<MockNetworkManager>, crate::network::Subscription) {
        let (mut manager, _headers, _filter) = setup_synced_manager_at_tip().await;
        manager.set_state(SyncState::WaitingForConnections);
        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let subscription = manager.subscription(&requests).await.unwrap();
        manager.start_sync(&requests).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert_eq!(manager.progress.filter_header_tip_height(), 100);
        let stored = manager.filter_header_storage.read().await.get_filter_tip_height().await;
        assert_eq!(stored.unwrap(), Some(101));
        mock.clear_sent().await;
        (manager, mock, subscription)
    }

    /// BL-1226: a filter-header tip whose `FilterHeadersStored` never reached the filters (a
    /// lagged event bus, a failed handling) is taken by the tick as the event would take it.
    #[tokio::test]
    async fn a_tick_takes_a_stored_filter_header_tip_that_no_event_brought() {
        let (mut by_event, event_network, _event_sub) =
            synced_below_the_stored_filter_header_tip().await;
        let requests: Arc<dyn NetworkManager> = event_network.clone();
        let stored = SyncEvent::FilterHeadersStored {
            start_height: 101,
            end_height: 101,
            tip_height: 101,
        };
        by_event.handle_sync_event(&stored, &requests).await.unwrap();
        let event_sent = event_network.sent_messages().await;
        assert!(event_sent
            .iter()
            .any(|msg| matches!(msg, NetworkMessage::GetCFilters(get) if get.start_height == 101)));

        let (mut by_tick, tick_network, _tick_sub) =
            synced_below_the_stored_filter_header_tip().await;
        let requests: Arc<dyn NetworkManager> = tick_network.clone();
        by_tick.tick(&requests).await.unwrap();
        assert_eq!(by_tick.progress.filter_header_tip_height(), 101, "the tick took no tip");
        assert_eq!(by_tick.progress.target_height(), 101);
        assert_eq!(by_tick.state(), SyncState::Syncing);
        assert_eq!(tick_network.sent_messages().await, event_sent);
        assert_eq!(by_tick.state(), by_event.state());
        assert_eq!(by_tick.active_batches.keys().collect::<Vec<_>>(), vec![&101]);
        assert_eq!(
            by_tick.active_batches.keys().collect::<Vec<_>>(),
            by_event.active_batches.keys().collect::<Vec<_>>()
        );
    }

    /// BL-1226: a stored filter-header tip no event brought while the filters were `Syncing` is
    /// taken at the first tick after they read `Synced`, as the event would take it.
    #[tokio::test]
    async fn a_tip_no_event_brought_while_syncing_is_taken_once_synced() {
        let (mut by_event, event_network, _event_sub) =
            synced_below_the_stored_filter_header_tip().await;
        let requests: Arc<dyn NetworkManager> = event_network.clone();
        let stored = SyncEvent::FilterHeadersStored {
            start_height: 101,
            end_height: 101,
            tip_height: 101,
        };
        by_event.handle_sync_event(&stored, &requests).await.unwrap();
        let event_sent = event_network.sent_messages().await;
        assert!(event_sent
            .iter()
            .any(|msg| matches!(msg, NetworkMessage::GetCFilters(get) if get.start_height == 101)));

        let (mut by_tick, tick_network, _tick_sub) =
            synced_below_the_stored_filter_header_tip().await;
        let requests: Arc<dyn NetworkManager> = tick_network.clone();
        by_tick.set_state(SyncState::Syncing);
        by_tick.tick(&requests).await.unwrap();
        assert_eq!(by_tick.state(), SyncState::Synced, "the Syncing tick completes 100");
        assert_eq!(by_tick.progress.filter_header_tip_height(), 100);
        assert!(tick_network.sent_messages().await.is_empty(), "the Syncing tick sent a request");

        by_tick.tick(&requests).await.unwrap();
        assert_eq!(by_tick.progress.filter_header_tip_height(), 101, "the synced tick took no tip");
        assert_eq!(by_tick.progress.target_height(), 101);
        assert_eq!(by_tick.state(), SyncState::Syncing);
        assert_eq!(tick_network.sent_messages().await, event_sent);
        assert_eq!(
            by_tick.active_batches.keys().collect::<Vec<_>>(),
            by_event.active_batches.keys().collect::<Vec<_>>()
        );
    }

    /// BL-1226 control: with the stored filter-header tip already taken, a synced tick takes
    /// nothing and sends nothing.
    #[tokio::test]
    async fn a_synced_tick_at_the_stored_filter_header_tip_sends_nothing() {
        let (mut manager, network, _sub) = synced_below_the_stored_filter_header_tip().await;
        let requests: Arc<dyn NetworkManager> = network.clone();
        let stored = SyncEvent::FilterHeadersStored {
            start_height: 101,
            end_height: 101,
            tip_height: 101,
        };
        manager.handle_sync_event(&stored, &requests).await.unwrap();
        let cfilter = CFilter {
            filter_type: 0,
            block_hash: Header::dummy_batch(0..102)[101].block_hash(),
            filter: BlockFilter::new(&[0u8; 32]).content,
        };
        let peer = crate::network::PeerRef::mock("127.0.0.1:19999".parse().unwrap(), 1);
        manager.answer(peer, NetworkMessage::CFilter(cfilter), &requests).await.unwrap();
        manager.tick(&requests).await.unwrap();
        assert_eq!(manager.progress.committed_height(), 101);
        assert_eq!(manager.state(), SyncState::Synced);
        network.clear_sent().await;

        manager.tick(&requests).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert_eq!(manager.progress.filter_header_tip_height(), 101);
        assert!(network.sent_messages().await.is_empty());
    }

    /// A node that restores its filter header tip ahead of its stored filter
    /// bodies (headers at 101, bodies and commit at 100) must download and
    /// commit the boundary body on reconnect. `start_sync` delegates to the
    /// download path, which sees the scan frontier at or below the restored
    /// tip and requests the boundary body rather than parking in
    /// `WaitForEvents` and never asking for it.
    #[tokio::test]
    async fn test_start_sync_filter_headers_ahead_of_bodies_commits_boundary() {
        let (mut manager, headers, boundary_filter) = setup_synced_manager_at_tip().await;

        // Filter headers restored ahead of the stored filter bodies.
        manager.progress.update_filter_header_tip_height(101);
        manager.set_state(SyncState::WaitingForConnections);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let _sub_filters = manager.subscription(&requests).await.unwrap();

        // Reconnect delegates to the download path, which must request the
        // boundary body at 101 rather than parking without asking for it.
        let events = manager.start_sync(&requests).await.unwrap();
        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(!events.iter().any(|e| matches!(e, SyncEvent::SyncStart { .. })));
        assert!(manager.active_batches.contains_key(&101));

        let mut requested_boundary = false;
        for msg in mock.sent_messages().await {
            if let NetworkMessage::GetCFilters(get) = msg {
                assert_eq!(get.start_height, 101, "unexpected filter re-download");
                requested_boundary = true;
            }
        }
        assert!(requested_boundary, "boundary filter body 101 must be requested");

        // The peer answers with the boundary filter body over the real path.
        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let cfilter = CFilter {
            filter_type: 0,
            block_hash: headers[101].block_hash(),
            filter: boundary_filter.content.clone(),
        };
        manager
            .answer(
                crate::network::PeerRef::mock(peer, 1),
                NetworkMessage::CFilter(cfilter),
                &requests,
            )
            .await
            .unwrap();

        manager.tick(&requests).await.unwrap();

        assert_eq!(manager.progress.committed_height(), 101);
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(manager.active_batches.is_empty());
    }

    #[tokio::test]
    async fn test_handle_new_filter_headers_stays_synced_when_already_synced() {
        let mut manager = create_test_manager().await;

        // Already in Synced state with matching heights — should stay Synced without
        // emitting duplicate events.
        manager.set_state(SyncState::Synced);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(100);
        manager.filter_pipeline.init(101, 100);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.handle_new_filter_headers(100, &requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.is_empty());
    }

    /// A wallet whose `synced_height` sits below the manager's `committed_height`
    /// must trigger a rescan from the wallet's height. This simulates a wallet
    /// being added at runtime behind current scan progress.
    #[tokio::test]
    async fn test_tick_rescans_when_wallet_falls_behind_committed() {
        let mut manager = create_test_manager().await;

        // Set up a single address on the wallet and a real matching filter at
        // height 50 so scan_batch can emit a `BlocksNeeded` for it on rescan.
        let address = dashcore::Address::dummy(Network::Regtest, 7);
        manager.wallet.write().await.set_addresses(vec![address.clone()]);

        // Build matching block + filter at height 50.
        let tx = Transaction::dummy(&address, 0..0, &[50u64]);
        let block_at_50 = Block::dummy(50, vec![tx]);
        let filter_at_50 = BlockFilter::dummy(&block_at_50);

        // Headers must form a contiguous range so the storage segment is
        // fully populated. Only the height-50 entry needs to be the real
        // header; the rest are dummies and never get matched against.
        let mut headers: Vec<dashcore::Header> = dashcore::block::Header::dummy_batch(0..201);
        headers[50] = block_at_50.header;
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Persist a filter at every height in 0..=100 so `load_filters` over
        // the initial batch range succeeds. Non-matching heights get a
        // throwaway filter, only height 50 gets the address-matching one.
        let mut filter_store = manager.filter_storage.write().await;
        let dummy_filter = BlockFilter::new(&[0u8; 32]);
        for h in 0..=100u32 {
            if h == 50 {
                filter_store.store_filter(h, &filter_at_50.content).await.unwrap();
            } else {
                filter_store.store_filter(h, &dummy_filter.content).await.unwrap();
            }
        }
        drop(filter_store);

        // Manager believes filters are committed up to 100. Filter headers
        // and target are pinned at 100 too so start_download immediately
        // scans the freshly created batch instead of waiting for downloads.
        manager.set_state(SyncState::Synced);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(100);

        // Pre-populate in-flight state so we can verify reset_for_rescan runs.
        manager.active_batches.insert(101, FiltersBatch::new(101, 200, HashMap::new()));
        let stale_hash = dashcore::block::Header::dummy(0).block_hash();
        let stale_key = FilterMatchKey::new(150, stale_hash);
        manager.tracker.record_processed(150, stale_hash, &BTreeSet::from([MOCK_WALLET_ID]));
        manager.filter_pipeline.init(101, 200);

        // MockWallet defaults to synced_height=0, so wallets_behind(100) = {MOCK_WALLET_ID}.
        assert_eq!(manager.wallet.read().await.synced_height(), 0);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Sanity: the pre-populated stale processed record is present, so
        // `track` for the same wallet would short-circuit to AlreadyProcessed.
        assert_eq!(
            manager.tracker.track(&stale_key, 0, BTreeSet::from([MOCK_WALLET_ID])),
            BlockTrackResult::AlreadyProcessed
        );
        // Undo the side effect of the probing `track` so the original
        // processed record is the only state present going into `tick`.
        manager.tracker.clear();
        manager.tracker.record_processed(150, stale_hash, &BTreeSet::from([MOCK_WALLET_ID]));

        let events = manager.tick(&requests).await.unwrap();

        // Old in-flight state was cleared and a fresh batch was created at scan_start=0.
        assert!(!manager.active_batches.contains_key(&101));
        assert!(manager.active_batches.contains_key(&0));
        // The stale pre-populated record was wiped by `reset_for_rescan`:
        // a fresh `track` for the same wallet now returns `NewlyTracked`.
        assert!(matches!(
            manager.tracker.track(&stale_key, 0, BTreeSet::from([MOCK_WALLET_ID])),
            BlockTrackResult::NewlyTracked { .. }
        ));

        // start_download set committed_height to scan_start - 1 = 0.
        assert_eq!(manager.progress.committed_height(), 0);
        assert_eq!(manager.state(), SyncState::Syncing);

        // Verify a `BlocksNeeded` event was emitted that includes MOCK_WALLET_ID
        // for the matching block at height 50.
        let blocks_needed = events
            .iter()
            .find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                    ..
                } => Some(blocks),
                _ => None,
            })
            .expect("BlocksNeeded event from rescan");
        let key_50 = FilterMatchKey::new(50, block_at_50.block_hash());
        let attribution = blocks_needed.get(&key_50).expect("entry for matching block 50");
        assert!(attribution.contains(&MOCK_WALLET_ID));
    }

    /// When every managed wallet is at or beyond `committed_height`, the rescan
    /// trigger must not fire even though the aggregate `synced_height` could
    /// otherwise look stale.
    #[tokio::test]
    async fn test_tick_does_not_rescan_when_no_wallets_behind() {
        let mut manager = create_test_manager().await;

        // Wallet at synced_height=200, manager committed at 100 → no wallets behind.
        manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, 200);

        manager.set_state(SyncState::Synced);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(200);
        manager.progress.update_target_height(200);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.tick(&requests).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.progress.committed_height(), 100);
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(manager.active_batches.is_empty());

        // A wallet below the anchor is "behind" by the raw comparison, yet
        // needs nothing that any scan could reach. Restarting for it is what
        // wiped the in-flight batches. 199_998 rather than only 0 so a fix
        // keyed on "synced_height == 0" does not pass.
        for synced in [0, 1, 199_998, 199_999, 200_000] {
            let mut manager = create_anchored_test_manager(200_000, 10).await;
            manager.wallet.write().await.update_wallet_synced_height(&MOCK_WALLET_ID, synced);
            manager.set_state(SyncState::Synced);
            manager.progress.update_committed_height(199_999);
            manager.progress.update_stored_height(200_010);
            manager.progress.update_filter_header_tip_height(200_010);
            manager.progress.update_target_height(200_010);

            let events = manager.tick(&requests).await.unwrap();

            assert!(events.is_empty(), "synced_height {synced} produced events");
            assert!(
                manager.active_batches.is_empty(),
                "synced_height {synced} triggered a rescan below the anchor"
            );
            assert_eq!(manager.progress.committed_height(), 199_999, "synced_height {synced}");
            assert_eq!(manager.state(), SyncState::Synced, "synced_height {synced}");
        }
    }

    /// A wallet whose `synced_height` sits below the chain anchor must still
    /// reach `Synced`. This is the mainnet stall: the CLI creates wallets with
    /// birth height 0 while `hd_wallet_sync_floor` anchors the chain at the
    /// checkpoint above it, so `synced_height` stayed at 0 and every tick threw
    /// the scan away and started over.
    #[tokio::test]
    async fn anchored_chain_advances_a_wallet_that_starts_below_the_anchor() {
        let mut manager = create_anchored_test_manager(200_000, 10).await;
        manager.wallet.write().await.set_addresses(vec![Address::dummy(Network::Regtest, 7)]);
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 0);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        manager.handle_new_filter_headers(200_010, &requests).await.unwrap();
        assert!(
            manager.active_batches.contains_key(&200_000),
            "the first batch starts at the anchor, not at the wallet's synced_height"
        );
        assert_eq!(manager.progress.committed_height(), 199_999);

        manager.tick(&requests).await.unwrap();

        assert_eq!(
            manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID),
            200_010,
            "the batch covers everything the wallet can ever be scanned for, so it certifies it"
        );
        assert_eq!(manager.progress.committed_height(), 200_010);
        assert!(manager.active_batches.is_empty());
        assert_eq!(manager.state(), SyncState::Synced);

        // A second tick must be a no-op rather than the start of another round.
        manager.tick(&requests).await.unwrap();
        assert_eq!(manager.progress.committed_height(), 200_010);
        assert!(manager.active_batches.is_empty());
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&MOCK_WALLET_ID), 200_010);
    }

    /// The observed symptom of the stall: the same range requested over and
    /// over. A tick must not discard filters that are still in flight, which a
    /// rescan does by replacing the whole pipeline.
    #[tokio::test]
    async fn anchored_chain_tick_does_not_rerequest_in_flight_filters() {
        let mut manager = create_anchored_test_manager(200_000, 10).await;
        // Drop the stored filters so the batch needs a real download.
        manager.filter_storage.write().await.clear_filters().await.unwrap();
        manager.progress.update_stored_height(0);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let _sub_filters = manager.subscription(&requests).await.unwrap();

        manager.handle_new_filter_headers(200_010, &requests).await.unwrap();

        assert_eq!(
            drain_getcfilters(&mock).await,
            1,
            "the initial download issues exactly one getcfilters"
        );

        // The mock drops duplicate requests, so check the in-flight receipts survive instead.
        let headers =
            manager.header_storage.read().await.load_headers(200_000..200_011).await.unwrap();
        let filter = BlockFilter::new(&[0u8; 32]);
        for (idx, header) in headers.iter().enumerate().take(10) {
            manager.filter_pipeline.receive_with_data(
                200_000 + idx as u32,
                *header.hash(),
                &filter.content,
            );
        }

        manager.tick(&requests).await.unwrap();

        assert_eq!(
            manager.filter_pipeline.receive_with_data(
                200_010,
                *headers[10].hash(),
                &filter.content
            ),
            Some(200_000),
            "a tick re-requested filters that were still in flight"
        );
    }

    /// A wallet added at runtime reports `synced_height = 0` regardless of what
    /// the client anchored at, so raising the birth height at construction does
    /// not cover this path. It must converge, not rescan forever.
    #[tokio::test]
    async fn anchored_chain_converges_for_a_wallet_added_after_the_anchor() {
        let wallet_a: WalletId = [0xA1; 32];
        let wallet_b: WalletId = [0xB2; 32];
        let multi = Arc::new(RwLock::new(MultiMockWallet::new()));
        multi.write().await.insert_wallet(
            wallet_a,
            MockWalletState {
                synced_height: 200_010,
                ..MockWalletState::default()
            },
        );

        let mut manager = create_multi_test_manager(multi.clone()).await;
        seed_anchored_storage(&manager, 200_000, 10).await;

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Reach the frontier with only wallet A present.
        manager.handle_new_filter_headers(200_010, &requests).await.unwrap();
        manager.tick(&requests).await.unwrap();
        assert!(manager.active_batches.is_empty());
        assert_eq!(manager.progress.committed_height(), 200_010);

        // Wallet B joins afterwards, reporting 0 like every runtime add does.
        // This one genuinely needs a rescan, so the floor must not suppress it.
        multi.write().await.insert_wallet(wallet_b, MockWalletState::default());

        for _ in 0..3 {
            manager.tick(&requests).await.unwrap();
        }

        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_b),
            200_010,
            "the newly added wallet is certified for everything above the anchor"
        );
        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_a),
            200_010,
            "the already-synced wallet never regresses"
        );
        assert!(manager.active_batches.is_empty());
    }

    /// A wallet rewound while its batch waits for a block is not certified over the heights
    /// the scan skipped for it. Wallet B at 0 starts the batch below wallet A's checkpoint.
    #[tokio::test]
    async fn rewind_while_a_batch_waits_does_not_certify_heights_the_scan_skipped() {
        let mut wm = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
        let options = WalletAccountCreationOptions::Default;
        let wallet_a = wm
            .create_wallet_from_mnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                0,
                options.clone(),
            )
            .unwrap();
        let wallet_b = wm
            .create_wallet_from_mnemonic(
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
                0,
                options,
            )
            .unwrap();
        wm.update_wallet_synced_height(&wallet_a, 10);
        let watched = coinjoin_external_addresses(&wm, &wallet_a, 1).remove(0);
        let wallet = Arc::new(RwLock::new(wm));
        let mut manager = create_multi_test_manager(Arc::clone(&wallet)).await;
        let block_40 = Block::dummy(40, vec![Transaction::dummy(&watched, 0..1, &[100_000])]);
        anchor_headers_at(&manager.header_storage, 0, 101).await;
        {
            let mut filter_store = manager.filter_storage.write().await;
            let empty = BlockFilter::new(&[0; 32]);
            for height in 0..=100 {
                let filter = if height == 40 {
                    BlockFilter::dummy(&block_40)
                } else {
                    empty.clone()
                };
                filter_store.store_filter(height, &filter.content).await.unwrap();
            }
        }

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.handle_new_filter_headers(100, &network).await.unwrap();
        assert!(events.iter().any(|e| matches!(e, SyncEvent::BlocksNeeded { .. })));
        assert!(manager.active_batches.contains_key(&0), "the batch waits for block 40");

        wallet.write().await.get_wallet_info_mut(&wallet_a).unwrap().update_synced_height(0);
        let wallets = BTreeSet::from([wallet_a]);
        let result = wallet
            .write()
            .await
            .process_block_for_wallets(&block_40, block_40.block_hash(), 40, &wallets)
            .await;
        let processed = SyncEvent::BlockProcessed {
            block_hash: block_40.block_hash(),
            height: 40,
            wallets,
            new_scripts: result.new_scripts,
            confirmed_txids: vec![],
            scan: manager.scan,
        };
        manager.handle_sync_event(&processed, &network).await.unwrap();

        assert!(!manager.active_batches.contains_key(&0), "the batch committed");
        assert_eq!(wallet.read().await.wallet_synced_height(&wallet_b), 100);
        assert_eq!(wallet.read().await.wallet_synced_height(&wallet_a), 0);

        manager.tick(&network).await.unwrap();
        assert!(manager.active_batches.contains_key(&0), "the tick rescans wallet A");
    }

    /// A wallet rewound below its birth height, as a full rescan does, is certified again
    /// by the scan that starts at its birth height, and the sync completes.
    #[tokio::test]
    async fn rescan_below_birth_completes_when_headers_start_under_the_birth_height() {
        let mut wm = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
        let wallet_id = wm
            .create_wallet_from_mnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                100,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        wm.get_wallet_info_mut(&wallet_id).unwrap().update_synced_height(0);
        let wallet = Arc::new(RwLock::new(wm));
        let mut manager = create_multi_test_manager(Arc::clone(&wallet)).await;
        seed_anchored_storage(&manager, 1, 109).await;

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut events = manager.handle_new_filter_headers(110, &network).await.unwrap();
        for _ in 0..3 {
            events.extend(manager.tick(&network).await.unwrap());
        }

        assert_eq!(wallet.read().await.wallet_synced_height(&wallet_id), 110);
        assert!(events.iter().any(|e| matches!(e, SyncEvent::FiltersSyncComplete { .. })));
    }

    /// `committed_height = 0` on a fresh manager must not falsely trip the
    /// rescan trigger. `wallets_behind(0)` returns an empty set since heights
    /// are unsigned, so no wallet can be strictly less than 0.
    #[tokio::test]
    async fn test_tick_does_not_rescan_at_genesis_committed() {
        let mut manager = create_test_manager().await;
        // Default state: committed_height=0, wallet synced_height=0, state=WaitForEvents.
        assert_eq!(manager.progress.committed_height(), 0);
        assert_eq!(manager.state(), SyncState::WaitForEvents);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.tick(&requests).await.unwrap();

        assert!(events.is_empty());
        assert!(manager.is_idle());
        assert_eq!(manager.state(), SyncState::WaitForEvents);
    }

    /// The rescan trigger only fires in `Syncing | Synced | WaitForEvents`.
    /// `WaitingForConnections` must be skipped since we're not actively syncing.
    #[tokio::test]
    async fn test_tick_does_not_rescan_in_waiting_for_connections() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::WaitingForConnections);
        manager.progress.update_committed_height(100);

        // Wallet behind committed — would normally trip the trigger.
        assert!(!manager.wallet.read().await.wallets_behind(100).is_empty());

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.tick(&requests).await.unwrap();

        assert!(events.is_empty());
        // committed_height not lowered, no batches created.
        assert_eq!(manager.progress.committed_height(), 100);
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert!(manager.active_batches.is_empty());
    }

    /// `on_disconnect` for `FiltersManager` keeps the block-match tracker,
    /// active batches (with their `pending_blocks` counters), pending verified
    /// batches, and per-batch filter receipts, and moves any in-flight
    /// `getcfilters` slots back to pending so the next `send_pending` reissues
    /// them. This keeps `FiltersManager.tracker` in lockstep with
    /// `BlocksManager`'s preserved pipeline so already-counted matches do not
    /// leak into a permanent non-zero `pending_blocks`.
    #[tokio::test]
    async fn test_on_disconnect_preserves_in_progress_work() {
        let mut manager = create_test_manager().await;

        let key = FilterMatchKey::new(100, dashcore::block::Header::dummy(0).block_hash());
        let wallet_id = MOCK_WALLET_ID;

        let mut batch = FiltersBatch::new(0, 999, HashMap::new());
        batch.set_pending_blocks(1);
        manager.active_batches.insert(0, batch);
        manager.tracker.track(&key, 0, BTreeSet::from([wallet_id]));
        manager.pending_batches.insert(FiltersBatch::new(1000, 1999, HashMap::new()));
        manager.filter_pipeline.init(0, 1999);

        manager.on_disconnect();

        assert!(manager.active_batches.contains_key(&0));
        assert_eq!(
            manager.active_batches.get(&0).unwrap().pending_blocks(),
            1,
            "active batch's pending_blocks counter must not be reset"
        );
        assert_eq!(
            manager.tracker.track(&key, 0, BTreeSet::from([wallet_id])),
            BlockTrackResult::InFlight {
                wallets: BTreeSet::from([wallet_id])
            },
            "tracker must still see the hash as in-flight"
        );
        assert_eq!(manager.pending_batches.len(), 1);

        // Sanity check: the full-reset path (`reset_for_rescan`) does wipe
        // everything — the two paths must remain distinct.
        manager.reset_for_rescan();
        assert!(manager.active_batches.is_empty());
        assert!(manager.pending_batches.is_empty());
        assert!(manager.tracker.is_empty());
    }

    #[tokio::test]
    async fn test_handle_new_filter_headers_starts_scan_when_stored_equals_tip() {
        let mut manager = create_test_manager().await;

        let headers = dashcore::block::Header::dummy_batch(0..101);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        // Populate filter storage so load_filters succeeds during lookahead
        {
            let dummy_filter = BlockFilter::new(&[0u8; 32]);
            let mut fs = manager.filter_storage.write().await;
            for h in 0..=100 {
                fs.store_filter(h, &dummy_filter.content).await.unwrap();
            }
        }

        // Filters stored but not yet committed (restart scenario).
        manager.set_state(SyncState::Synced);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_committed_height(0);
        manager.progress.update_target_height(1000);
        manager.filter_pipeline.init(101, 100);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // committed(0) < tip(100) fires the guard even though stored == tip.
        // Because stored >= tip, send_pending is skipped (no downloads needed).
        let _events = manager.handle_new_filter_headers(100, &requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(
            manager.active_batches.contains_key(&0),
            "expected lookahead batch at processing_height=0, got keys: {:?}",
            manager.active_batches.keys().collect::<Vec<_>>()
        );
    }

    /// When the filter header tip grows while a historical rescan is still
    /// draining `active_batches`, the boundary block must still get a
    /// processing batch. `handle_new_filter_headers` must create the lookahead
    /// batch even with a non-empty active set, or a block landing during a
    /// restart reinit window gets its body downloaded but never a processing
    /// batch, freezing `committed_height` one below tip. Asserted directly
    /// after the call (no `tick`) so the deterministic path is verified in
    /// isolation.
    #[tokio::test]
    async fn test_handle_new_filter_headers_extends_boundary_during_rescan() {
        let mut manager = create_test_manager().await;

        let headers = Header::dummy_batch(0..102);
        manager
            .header_storage
            .write()
            .await
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        {
            let dummy_filter = BlockFilter::new(&[0u8; 32]);
            let mut fs = manager.filter_storage.write().await;
            for h in 0..=101 {
                fs.store_filter(h, &dummy_filter.content).await.unwrap();
            }
        }

        // Historical rescan in progress: an active batch ends at the old tip
        // 100, filters stored through 101, committed still climbing.
        manager.set_state(SyncState::Syncing);
        manager.progress.update_committed_height(0);
        manager.progress.update_stored_height(101);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(101);
        manager.active_batches.insert(0, FiltersBatch::new(0, 100, HashMap::new()));

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // New block 101 arrives: tip grows past the in-flight rescan boundary.
        manager.handle_new_filter_headers(101, &requests).await.unwrap();

        assert!(
            manager.active_batches.contains_key(&101),
            "boundary block 101 must get a processing batch even while a rescan \
             is draining active_batches, got keys: {:?}",
            manager.active_batches.keys().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_handle_new_filter_headers_skips_when_fully_committed() {
        let mut manager = create_test_manager().await;

        // Everything committed, stored, and at tip. No work to do.
        manager.set_state(SyncState::Synced);
        manager.progress.update_committed_height(100);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_target_height(1000);
        manager.filter_pipeline.init(101, 100);

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.handle_new_filter_headers(100, &requests).await.unwrap();

        assert_eq!(manager.state(), SyncState::Synced);
        assert!(events.is_empty());
        assert!(manager.active_batches.is_empty());
    }

    #[tokio::test]
    async fn test_try_process_batch_commits_after_scan_in_same_call() {
        let mut manager = create_test_manager().await;

        let headers = dashcore::block::Header::dummy_batch(0..101);
        manager
            .header_storage
            .write()
            .await
            .store_headers(
                &headers.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();
        {
            let dummy_filter = BlockFilter::new(&[0u8; 32]);
            let mut fs = manager.filter_storage.write().await;
            for h in 0..=100 {
                fs.store_filter(h, &dummy_filter.content).await.unwrap();
            }
        }

        manager.set_state(SyncState::Syncing);
        manager.progress.update_stored_height(100);
        manager.progress.update_filter_header_tip_height(100);
        manager.progress.update_committed_height(0);
        manager.progress.update_target_height(100);
        manager.processing_height = 0;

        // Create a batch that has all filters stored but is not yet scanned.
        // Phase 1 (commit) skips it because it's not scanned.
        // Phase 2 (scan) marks it scanned.
        // Phase 3 (second commit) commits it immediately.
        let mut batch = FiltersBatch::new(0, 100, manager.load_filters(0, 100).await.unwrap());
        batch.mark_verified();
        manager.active_batches.insert(0, batch);

        let events = manager.try_process_batch().await.unwrap();

        // Batch was scanned and committed in a single try_process_batch call.
        assert!(manager.active_batches.is_empty());
        assert_eq!(manager.progress.committed_height(), 100);
        assert!(
            events.iter().any(|e| matches!(
                e,
                SyncEvent::FiltersSyncComplete {
                    tip_height: 100
                }
            )),
            "expected FiltersSyncComplete, got {:?}",
            events
        );
    }
}
