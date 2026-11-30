//! Filters manager for parallel sync.
//!
//! Downloads compact block filters (BIP 157/158), verifies them against headers,
//! and matches against wallet to identify blocks for download.
//! Emits FiltersStored, FiltersSyncComplete and BlocksNeeded events.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use dashcore::bip158::{BlockFilter, FilterQuery};
use dashcore::ScriptBuf;

use super::batch::FiltersBatch;
use super::block_match_tracker::{BlockMatchTracker, BlockTrackResult, UNOWNED_BATCH};
use super::pipeline::FiltersPipeline;
use crate::error::SyncResult;
use crate::network::{NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::filters::util::get_prev_filter_header;
use crate::sync::{FiltersProgress, SyncEvent, SyncManager, SyncState};
use crate::validation::{FilterValidationInput, FilterValidator, Validator};

use crate::sync::progress::ProgressPercentage;
use dashcore::hash_types::FilterHeader;
use hex_conservative::DisplayHex;
use key_wallet_manager::WalletInterface;
use key_wallet_manager::{check_compact_filters_shard, FilterMatchKey, WalletId};
use tokio::sync::RwLock;

/// Fewest filters worth a task of their own.
const MATCH_CHUNK: usize = 256;

/// Matches `filters` against the scripts and elements on tokio tasks, one shard of the
/// map per runtime worker, so a 5000-filter batch is not matched on one core.
async fn match_filters(
    filters: &Arc<HashMap<FilterMatchKey, BlockFilter>>,
    scripts: Vec<ScriptBuf>,
    elements: Vec<Vec<u8>>,
    min_height: u32,
) -> BTreeSet<FilterMatchKey> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let shards = filters.len().div_ceil(MATCH_CHUNK).clamp(1, workers);
    let scripts: Arc<[ScriptBuf]> = scripts.into();
    let elements: Arc<[Vec<u8>]> = elements.into();
    let tasks: Vec<_> = (0..shards)
        .map(|shard| {
            let (filters, scripts, elements) =
                (Arc::clone(filters), Arc::clone(&scripts), Arc::clone(&elements));
            tokio::spawn(async move {
                check_compact_filters_shard(
                    &filters, &scripts, &elements, min_height, shard, shards,
                )
            })
        })
        .collect();
    let mut matches = BTreeSet::new();
    for task in tasks {
        matches.extend(task.await.expect("filter matching task panicked"));
    }
    matches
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

/// Newly watched scripts and elements still to be matched against the stored
/// filters of an already-committed range, for one wallet. Matched one chunk
/// per call, like a deferred batch rescan.
struct CommittedRescan {
    wallet_id: WalletId,
    by_pass: DerivedScripts,
    elements: Vec<Vec<u8>>,
    start_height: u32,
    next_height: u32,
    end_height: u32,
    /// Per item, how far batches that committed while this rescan was
    /// pending tested it, contiguously above `end_height`. Coverage at drain
    /// reaches this far, not just `end_height`.
    tested_through: HashMap<Vec<u8>, u32>,
}

impl CommittedRescan {
    fn items(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.by_pass
            .values()
            .flatten()
            .map(|script| script.as_bytes().to_vec())
            .chain(self.elements.iter().cloned())
    }
}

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
    /// Completed batches waiting for verification and storage.
    pub(super) pending_batches: BTreeSet<FiltersBatch>,
    /// Next batch start height to store (for filter verification/storage).
    next_batch_to_store: u32,

    // === Multi-batch processing state ===
    /// Active batches being processed (keyed by start_height).
    pub(super) active_batches: BTreeMap<u32, FiltersBatch>,
    /// Current block height being processed (for progress tracking).
    processing_height: u32,
    /// Per-block tracking state for matched blocks: in-flight blocks awaiting
    /// `BlockProcessed` and the per-wallet record of which wallets already
    /// have a given processed block applied.
    pub(super) tracker: BlockMatchTracker,
    /// Lowest height to sync down to, whatever a wallet's birth height: the
    /// explicit start height, or else the network's HD sync floor.
    sync_floor: u32,
    /// Committed-range rescans queued for newly watched scripts and elements.
    committed_rescans: VecDeque<CommittedRescan>,
    /// Per wallet, per script or element bytes, the highest height through
    /// which it has been matched contiguously from the scan floor, across
    /// committed batches and committed rescans.
    committed_coverage: HashMap<WalletId, HashMap<Vec<u8>, u32>>,
    /// Wallets whose coverage has been seeded from their `synced_height`.
    coverage_seeded: HashSet<WalletId>,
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
        sync_floor: u32,
    ) -> Self {
        let committed_height = wallet.read().await.synced_height();
        let checks_derived_addresses = wallet.read().await.checks_derived_addresses();
        let stored_height = filter_storage.read().await.filter_tip_height().await.unwrap_or(0);
        let target_height =
            header_storage.read().await.get_tip().await.map(|t| t.height()).unwrap_or(0);
        let filter_header_tip = filter_header_storage
            .read()
            .await
            .get_filter_tip_height()
            .await
            .ok()
            .flatten()
            .unwrap_or(0);

        let mut initial_progress = FiltersProgress::default();
        initial_progress.update_committed_height(committed_height);
        initial_progress.update_stored_height(stored_height);
        initial_progress.update_target_height(target_height);
        initial_progress.update_filter_header_tip_height(filter_header_tip);

        let mut manager = Self {
            progress: initial_progress,
            header_storage,
            filter_header_storage,
            filter_storage,
            wallet,
            filter_pipeline: FiltersPipeline::new(),
            pending_batches: BTreeSet::new(),
            next_batch_to_store: 0,
            // Multi-batch processing
            active_batches: BTreeMap::new(),
            processing_height: 0,
            tracker: BlockMatchTracker::new(checks_derived_addresses),
            sync_floor,
            committed_rescans: VecDeque::new(),
            committed_coverage: HashMap::new(),
            coverage_seeded: HashSet::new(),
        };
        manager.seed_unseen_coverage().await;
        manager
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

    pub(super) fn has_committed_rescans(&self) -> bool {
        !self.committed_rescans.is_empty()
    }

    /// Drop all in-flight processing state so a fresh scan can begin from a
    /// rolled-back `committed_height`. Used by the wallet-rescan trigger in
    /// `tick` when a wallet's `synced_height` falls below the manager's
    /// current scan progress. Distinct from `on_disconnect`, which keeps
    /// in-progress work intact. Releases the wanted batches, since their
    /// replies will not reach a tracker to do it.
    pub(super) async fn reset_for_rescan(&mut self, network: &Arc<dyn NetworkManager>) {
        self.active_batches.clear();
        self.tracker.clear();
        // Committed rescans and coverage survive: their ranges are over the
        // stored filters a reset keeps, and dropping them would reopen the
        // missed-payment window for scripts no batch in the new round may
        // ever be behind for. The tracker records are gone, so the kept
        // jobs lose their deriving pass and re-apply rather than skip.
        for rescan in &mut self.committed_rescans {
            let scripts: HashSet<ScriptBuf> =
                std::mem::take(&mut rescan.by_pass).into_values().flatten().collect();
            if !scripts.is_empty() {
                rescan.by_pass.insert(UNKNOWN_PASS, scripts);
            }
        }
        self.pending_batches.clear();
        for stop_hash in self.filter_pipeline.wanted_stops() {
            network.release_request(RequestKey::CFilters(*stop_hash)).await;
        }
        self.filter_pipeline = FiltersPipeline::new();
    }

    async fn load_filters(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> SyncResult<HashMap<FilterMatchKey, BlockFilter>> {
        let loaded_filters =
            self.filter_storage.read().await.load_filters(start_height..end_height + 1).await?;

        let loaded_headers =
            self.header_storage.read().await.load_headers(start_height..end_height + 1).await?;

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

    /// The floor every scan starts at, as in `start_download` and the commit
    /// path's contiguity guard: heights below it count as covered.
    async fn scan_floor(&self, header_start: u32) -> u32 {
        self.wallet
            .read()
            .await
            .earliest_required_height()
            .await
            .max(self.sync_floor)
            .max(header_start)
    }

    /// The range a committed rescan can match against: the scan floor raised
    /// to the stored filters' start, since heights below it hold no filter,
    /// through the stored filters' tip.
    async fn committed_range(&self) -> Option<(u32, u32)> {
        let header_start = self.header_storage.read().await.get_start_height().await.unwrap_or(0);
        let floor = self.scan_floor(header_start).await;
        let storage = self.filter_storage.read().await;
        let stored_start = storage.filter_start_height().await?;
        let stored_tip = storage.filter_tip_height().await.unwrap_or(0);
        Some((floor.max(stored_start), stored_tip))
    }

    /// Seed the committed coverage of every wallet seen for the first time
    /// from its `synced_height`, which certifies the set it holds now.
    /// Anything it watches later gets no seed, so the committed rescan
    /// matches it from the floor.
    async fn seed_unseen_coverage(&mut self) {
        let wallet = self.wallet.read().await;
        for wallet_id in wallet.wallets_behind(u32::MAX) {
            if !self.coverage_seeded.insert(wallet_id) {
                continue;
            }
            let synced = wallet.wallet_synced_height(&wallet_id);
            let coverage = self.committed_coverage.entry(wallet_id).or_default();
            for script in wallet.scan_script_pubkeys_for(&wallet_id) {
                coverage.entry(script.as_bytes().to_vec()).or_insert(synced);
            }
            for element in wallet.monitored_filter_elements_for(&wallet_id) {
                coverage.entry(element).or_insert(synced);
            }
        }
    }

    fn refresh_retained_pass(&mut self) {
        let earliest = self
            .committed_rescans
            .iter()
            .flat_map(|rescan| rescan.by_pass.keys())
            .filter(|pass| **pass != UNKNOWN_PASS)
            .min()
            .copied();
        self.tracker.set_retain_from_pass(earliest);
        if earliest.is_none() {
            self.tracker.prune_at_or_below(self.progress.committed_height());
        }
    }

    /// Queue `by_pass` scripts and `elements` for matching against the stored
    /// filters of the committed range they have not covered yet. Items are
    /// grouped by the height their coverage ended at, and items already
    /// queued for this wallet are skipped.
    fn enqueue_committed_rescan(
        &mut self,
        wallet_id: WalletId,
        by_pass: DerivedScripts,
        elements: Vec<Vec<u8>>,
        floor: u32,
        end: u32,
    ) {
        if end < floor {
            return;
        }
        let queued: HashSet<Vec<u8>> = self
            .committed_rescans
            .iter()
            .filter(|rescan| rescan.wallet_id == wallet_id)
            .flat_map(|rescan| rescan.items())
            .collect();
        let start_for = |item: &[u8]| -> Option<u32> {
            if queued.contains(item) {
                return None;
            }
            let covered = self
                .committed_coverage
                .get(&wallet_id)
                .and_then(|coverage| coverage.get(item))
                .copied();
            let start = covered.map_or(floor, |covered| covered.saturating_add(1).max(floor));
            (start <= end).then_some(start)
        };

        let mut groups: BTreeMap<u32, (DerivedScripts, Vec<Vec<u8>>)> = BTreeMap::new();
        for (pass, scripts) in by_pass {
            for script in scripts {
                if let Some(start) = start_for(script.as_bytes()) {
                    groups.entry(start).or_default().0.entry(pass).or_default().insert(script);
                }
            }
        }
        for element in elements {
            if let Some(start) = start_for(&element) {
                let group_elements = &mut groups.entry(start).or_default().1;
                if !group_elements.contains(&element) {
                    group_elements.push(element);
                }
            }
        }

        for (start, (by_pass, elements)) in groups {
            if let Some(pending) = self.committed_rescans.iter_mut().find(|rescan| {
                rescan.wallet_id == wallet_id
                    && rescan.start_height == start
                    && rescan.next_height == rescan.start_height
            }) {
                for (pass, scripts) in by_pass {
                    pending.by_pass.entry(pass).or_default().extend(scripts);
                }
                for element in elements {
                    if !pending.elements.contains(&element) {
                        pending.elements.push(element);
                    }
                }
                pending.end_height = pending.end_height.max(end);
            } else {
                self.committed_rescans.push_back(CommittedRescan {
                    wallet_id,
                    by_pass,
                    elements,
                    start_height: start,
                    next_height: start,
                    end_height: end,
                    tested_through: HashMap::new(),
                });
            }
        }
        self.refresh_retained_pass();
    }

    /// Track rescan matches and build the `BlocksNeeded` map, returning it
    /// with the count of genuinely new blocks.
    fn track_rescan_matches(
        &mut self,
        block_to_wallets: BTreeMap<FilterMatchKey, BTreeMap<WalletId, RescanMatch>>,
        batch_start: u32,
    ) -> (BTreeMap<FilterMatchKey, BTreeSet<WalletId>>, u32) {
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
        (blocks_needed, new_blocks_count)
    }

    /// Match one chunk of the oldest queued committed rescan against the
    /// stored filters. One chunk per call keeps a tick short.
    pub(super) async fn rescan_next_committed(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let Some(front) = self.committed_rescans.front() else {
            return Ok(vec![]);
        };
        let (wallet_id, chunk_start, chunk_end) = (
            front.wallet_id,
            front.next_height,
            front.next_height.saturating_add(BATCH_PROCESSING_SIZE - 1).min(front.end_height),
        );
        // A restarted download may have cleared the stored filters: wait until
        // it has stored this chunk again.
        {
            let storage = self.filter_storage.read().await;
            let stored_start = storage.filter_start_height().await;
            if stored_start.is_none_or(|start| start > chunk_start)
                || storage.filter_tip_height().await? < chunk_end
            {
                return Ok(vec![]);
            }
        }
        let filters = Arc::new(self.load_filters(chunk_start, chunk_end).await?);

        let Some(front) = self.committed_rescans.front() else {
            return Ok(vec![]);
        };
        let scripts_vec: Vec<ScriptBuf> = front.by_pass.values().flatten().cloned().collect();
        let elements = front.elements.clone();
        let by_pass = front.by_pass.clone();

        let mut block_to_wallets: BTreeMap<FilterMatchKey, BTreeMap<WalletId, RescanMatch>> =
            BTreeMap::new();
        if !scripts_vec.is_empty() || !elements.is_empty() {
            let matches = match_filters(
                &filters,
                scripts_vec,
                elements.clone(),
                chunk_start.saturating_sub(1),
            )
            .await;
            for key in matches {
                let matched = rescan_match(filters.get(&key), &key, &by_pass, &elements);
                block_to_wallets.entry(key).or_default().insert(wallet_id, matched);
            }
        }
        // A match above `committed_height` (a wallet ahead of it) belongs to
        // the active batch holding its height, which must wait for it. The
        // rest belong to no batch yet; a batch created over them adopts them.
        // A match below every active batch belongs to the lowest, which
        // commits first.
        let mut by_batch: BTreeMap<u32, BTreeMap<FilterMatchKey, BTreeMap<WalletId, RescanMatch>>> =
            BTreeMap::new();
        for (key, matched) in block_to_wallets {
            let owner = match self.active_batches.range(..=key.height()).next_back() {
                Some((start, batch)) if batch.end_height() >= key.height() => *start,
                Some(_) => UNOWNED_BATCH,
                None => self.active_batches.keys().next().copied().unwrap_or(UNOWNED_BATCH),
            };
            by_batch.entry(owner).or_default().insert(key, matched);
        }
        let mut blocks_needed = BTreeMap::new();
        for (owner, matched) in by_batch {
            let (needed, new_blocks) = self.track_rescan_matches(matched, owner);
            if let Some(batch) = self.active_batches.get_mut(&owner) {
                batch.set_pending_blocks(batch.pending_blocks() + new_blocks);
            }
            blocks_needed.extend(needed);
        }

        let finished = match self.committed_rescans.front_mut() {
            Some(front) if chunk_end >= front.end_height => self.committed_rescans.pop_front(),
            Some(front) => {
                front.next_height = chunk_end + 1;
                None
            }
            None => None,
        };
        if let Some(rescan) = finished {
            let coverage = self.committed_coverage.entry(rescan.wallet_id).or_default();
            for item in rescan.items() {
                let through = rescan.tested_through.get(&item).copied().unwrap_or(0);
                let covered = coverage.entry(item).or_default();
                *covered = (*covered).max(rescan.end_height).max(through);
            }
            self.refresh_retained_pass();
        }

        if blocks_needed.is_empty() {
            Ok(vec![])
        } else {
            Ok(vec![SyncEvent::BlocksNeeded {
                blocks: blocks_needed,
            }])
        }
    }

    /// Initialize the filter download state and begin downloading from the current position.
    pub(super) async fn start_download(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        debug_assert!(self.is_idle(), "manager should have no in-flight state on start");
        self.seed_unseen_coverage().await;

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
        let (wallet_birth_height, wallet_committed_height) = {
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

        // Get header start height (for checkpoint sync)
        let header_start_height =
            self.header_storage.read().await.get_start_height().await.unwrap_or(0);

        // No scan reaches below the stored headers, so wait for them to be backfilled.
        let floor = wallet_birth_height.max(self.sync_floor);
        if floor < header_start_height {
            self.set_state(SyncState::WaitForEvents);
            return Ok(vec![SyncEvent::HeadersBackfillNeeded {
                height: floor,
            }]);
        }

        // Calculate scan start (where we need to start processing)
        // Must be at least header_start_height for checkpoint-based sync
        let scan_start = if wallet_committed_height > 0 {
            wallet_birth_height.max(wallet_committed_height + 1)
        } else {
            wallet_birth_height
        }
        .max(header_start_height);

        // An anchor above the wallet's birth height leaves a range that no scan
        // will ever cover. Beyond the funds in it, BIP44 discovery is
        // sequential, so usage hidden down there also stops the gap-limit
        // window from advancing and can mask later addresses.
        if header_start_height > wallet_birth_height {
            tracing::warn!(
                "Chain anchored at height {} but wallet birth height is {}: heights {}..{} will never be scanned, \
                 so funds and address usage in that range stay invisible",
                header_start_height,
                wallet_birth_height,
                wallet_birth_height,
                header_start_height.saturating_sub(1)
            );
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
            self.progress.update_stored_height(0);
        }

        // Determine download start (where we need to download from)
        // Must be at least header_start_height for checkpoint-based sync
        let download_start = if stored_covers_scan {
            (stored_filters_tip + 1).max(header_start_height)
        } else {
            scan_start
        };
        debug_assert!(
            {
                let held_from = stored_filters_start.filter(|_| stored_covers_scan);
                let held_from = held_from.unwrap_or(scan_start);
                self.committed_rescans.iter().all(|rescan| rescan.next_height >= held_from)
            },
            "a kept committed rescan starts below the filters storage will hold"
        );

        // Also wait until the filter headers reach below the filters we are about to download.
        let filter_header_start =
            self.filter_header_storage.read().await.get_filter_start_height().await;
        if filter_header_start.is_some_and(|start| start > download_start.saturating_sub(1)) {
            self.set_state(SyncState::WaitForEvents);
            return Ok(vec![]);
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
            // Only emit FiltersSyncComplete if we've also reached the chain tip
            // This prevents premature sync complete while filter headers are still syncing
            if self.progress.committed_height() >= self.progress.target_height() {
                self.set_state(SyncState::Synced);
                if !self.committed_rescans.is_empty() {
                    return Ok(vec![]);
                }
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
            let header_storage = self.header_storage.read().await;
            self.filter_pipeline.send_pending(network, &*header_storage).await?;
            drop(header_storage);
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

            let mut batch = self.pending_batches.pop_first().unwrap();

            tracing::debug!(
                "Storing filter batch {} to {} ({} filters)",
                batch.start_height(),
                batch.end_height(),
                batch.filters().len()
            );

            // Verify and store filters
            if !batch.verified() {
                // Load filter headers for verification
                let filter_headers = self
                    .filter_header_storage
                    .read()
                    .await
                    .load_filter_headers(batch.start_height()..batch.end_height() + 1)
                    .await?;

                let filter_headers_map: HashMap<u32, FilterHeader> = filter_headers
                    .into_iter()
                    .enumerate()
                    .map(|(idx, header)| (batch.start_height() + idx as u32, header))
                    .collect();

                let filter_header_storage = self.filter_header_storage.read().await;
                let prev_filter_header =
                    get_prev_filter_header(&*filter_header_storage, batch.start_height()).await?;
                drop(filter_header_storage);

                let validator = FilterValidator::new();
                let validation_input = FilterValidationInput {
                    filters: batch.filters(),
                    expected_headers: &filter_headers_map,
                    prev_filter_header,
                };
                validator.validate(validation_input)?;

                // Store verified filters to disk
                let mut filter_storage = self.filter_storage.write().await;
                for (key, filter) in batch.filters() {
                    filter_storage.store_filter(key.height(), &filter.content).await?;
                }
                drop(filter_storage);

                events.push(SyncEvent::FiltersStored {
                    start_height: batch.start_height(),
                    end_height: batch.end_height(),
                });
            }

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
            self.next_batch_to_store = batch.end_height() + 1;
        }

        // If we stored any batches, try to process the batch containing the current processing height.
        // This is called only when batches complete, not on every filter
        if !events.is_empty() {
            tracing::debug!(
                "Calling try_process_batch after storing batches (stored_height={}, target_height={})",
                self.progress.stored_height(),
                self.progress.target_height()
            );
            events.extend(self.try_process_batch().await?);
        }

        Ok(events)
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
            && self.committed_rescans.is_empty()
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

        // Read before the wallet write lock below, so header storage is never locked under it.
        let header_start = self.header_storage.read().await.get_start_height().await.unwrap_or(0);
        let floor = self.scan_floor(header_start).await;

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
                    for (wallet_id, generation_at_scan) in &scanned_wallets {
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
                        if wallet.wallet_account_generation(wallet_id) != *generation_at_scan {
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
                        let effective_synced = wallet
                            .wallet_synced_height(wallet_id)
                            .max(scan_floor.saturating_sub(1));
                        if effective_synced.saturating_add(1) >= batch_start {
                            wallet.update_wallet_synced_height(wallet_id, end);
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
            // Extend committed coverage for the items this batch tested, from
            // the batch's own record: no wallet lock is held here. An item
            // advances where its coverage already reached this batch, with
            // heights below the scan floor counting as covered, as in the
            // contiguity guard above. Where coverage cannot advance yet, a
            // pending committed rescan holding the item is credited instead,
            // so its drain does not leave coverage behind this batch.
            for (wallet_id, items) in batch.tested() {
                let pending: HashMap<Vec<u8>, usize> = self
                    .committed_rescans
                    .iter()
                    .enumerate()
                    .filter(|(_, rescan)| rescan.wallet_id == *wallet_id)
                    .flat_map(|(idx, rescan)| rescan.items().map(move |item| (item, idx)))
                    .collect();
                let coverage = self.committed_coverage.entry(*wallet_id).or_default();
                for item in items {
                    let reach = coverage.get(item).map_or(0, |covered| *covered);
                    let reach = reach.max(floor.saturating_sub(1));
                    if reach.saturating_add(1) >= batch_start {
                        coverage.insert(item.clone(), reach.max(end));
                    } else if let Some(&idx) = pending.get(item) {
                        let rescan = &mut self.committed_rescans[idx];
                        let through =
                            rescan.tested_through.get(item).copied().unwrap_or(rescan.end_height);
                        if through.saturating_add(1) >= batch_start {
                            rescan.tested_through.insert(item.clone(), through.max(end));
                        }
                    }
                }
            }
            // Drop processed-wallet records for the committed range, except
            // those a pending committed rescan still needs (the tracker
            // retains records at or after its earliest deriving pass).
            self.tracker.prune_at_or_below(end);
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
            let adopted = self.tracker.adopt_unowned(next_start, next_end);
            if let Some(batch) = self.active_batches.get_mut(&next_start) {
                batch.set_pending_blocks(batch.pending_blocks() + adopted);
            }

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
        let mut watched: HashMap<WalletId, (Vec<ScriptBuf>, u32)> = HashMap::new();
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
                // The same read-lock list feeds the committed-range check
                // below, so growth no `BlockProcessed` reported is queued
                // without rebuilding it under any other lock. Elements are
                // queued from the list `rescan_batch` already builds.
                watched.insert(*wallet_id, (monitored, wallet.wallet_synced_height(wallet_id)));
            }
        }

        if let Some((floor, stored_tip)) = self.committed_range().await {
            for (wallet_id, (scripts, synced)) in watched {
                let by_pass = DerivedScripts::from([(UNKNOWN_PASS, scripts.into_iter().collect())]);
                // A wallet ahead of `committed_height` gets the range through
                // its own checkpoint too: batches in between skipped its
                // heights, but the stored filters still hold them.
                let end = self.progress.committed_height().max(synced).min(stored_tip);
                self.enqueue_committed_rescan(wallet_id, by_pass, Vec::new(), floor, end);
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
        // Batches already committed cannot be deferred to: queue the same
        // scripts against their stored filters instead, through each
        // wallet's own checkpoint where that is ahead of `committed_height`.
        if let Some((floor, stored_tip)) = self.committed_range().await {
            let synced_heights: HashMap<WalletId, u32> = {
                let wallet = self.wallet.read().await;
                new_scripts.keys().map(|id| (*id, wallet.wallet_synced_height(id))).collect()
            };
            for (wallet_id, scripts) in new_scripts {
                let by_pass = DerivedScripts::from([(pass, scripts.iter().cloned().collect())]);
                let synced = synced_heights.get(wallet_id).copied().unwrap_or(0);
                let end = self.progress.committed_height().max(synced).min(stored_tip);
                self.enqueue_committed_rescan(*wallet_id, by_pass, Vec::new(), floor, end);
            }
        }
        let mut events = self.rescan_next_committed().await?;
        if let Some(&lowest) = self.active_batches.keys().next() {
            events.extend(self.rescan_deferred(lowest).await?);
        }
        Ok(events)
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
        let batch_end = batch.end_height();

        // Per-wallet `synced_height` snapshot so heights below the wallet's
        // own progress are skipped during the rescan, plus the filter elements
        // this batch was never matched against. A block that matches an older
        // element was already found when that element was matched.
        let mut synced_heights: HashMap<WalletId, u32> = HashMap::new();
        let mut filter_elements: HashMap<WalletId, Vec<Vec<u8>>> = HashMap::new();
        let mut all_elements: HashMap<WalletId, Vec<Vec<u8>>> = HashMap::new();
        {
            let wallet = self.wallet.read().await;
            for id in new_scripts.keys() {
                synced_heights.insert(*id, wallet.wallet_synced_height(id));
                let elements = wallet.monitored_filter_elements_for(id);
                let untested: Vec<Vec<u8>> = batch.untested(id, &elements).cloned().collect();
                if !untested.is_empty() {
                    filter_elements.insert(*id, untested);
                }
                if !elements.is_empty() {
                    all_elements.insert(*id, elements);
                }
            }
        }
        // Queue the same element lists against the committed range: an element
        // first watched after a batch committed is found there, not here.
        if let Some((floor, stored_tip)) = self.committed_range().await {
            for (wallet_id, elements) in all_elements {
                let synced = synced_heights.get(&wallet_id).copied().unwrap_or(0);
                let end = self.progress.committed_height().max(synced).min(stored_tip);
                self.enqueue_committed_rescan(
                    wallet_id,
                    DerivedScripts::new(),
                    elements,
                    floor,
                    end,
                );
            }
        }
        if filter_elements.is_empty() && new_scripts.values().all(BTreeMap::is_empty) {
            return Ok(vec![]);
        }

        tracing::info!(
            "Rescan filters ({}-{}) for new scripts across {} wallets",
            batch_start,
            batch_end,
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
        let (blocks_needed, new_blocks_count) =
            self.track_rescan_matches(block_to_wallets, batch_start);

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
        let behind = wallet.wallets_behind(batch_end);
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
        let scanned_wallets: BTreeMap<WalletId, u64> = behind
            .iter()
            .map(|wallet_id| (*wallet_id, wallet.wallet_account_generation(wallet_id)))
            .collect();
        drop(wallet);

        // A wallet first seen here, added after `start_download`, is seeded
        // from the set it holds now. Coverage of anything a scanned wallet no
        // longer watches is dropped.
        for state in &wallet_states {
            let seed = self.coverage_seeded.insert(state.id);
            let watched: HashSet<&[u8]> = state
                .scripts
                .iter()
                .map(|script| script.as_bytes())
                .chain(state.elements.iter().map(Vec::as_slice))
                .collect();
            let coverage = self.committed_coverage.entry(state.id).or_default();
            coverage.retain(|item, _| watched.contains(item.as_slice()));
            if seed {
                for item in watched {
                    coverage.entry(item.to_vec()).or_insert(state.synced);
                }
            }
        }
        for wallet_id in &behind {
            self.coverage_seeded.insert(*wallet_id);
        }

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
            });
        }

        Ok(events)
    }

    /// Handle notification that new filter headers are available.
    /// Used by both FilterHeadersSyncComplete and FilterHeadersStored events.
    pub(super) async fn handle_new_filter_headers(
        &mut self,
        tip_height: u32,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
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
                    let header_storage = self.header_storage.read().await;
                    self.filter_pipeline.send_pending(network, &*header_storage).await?;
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
        PersistentFilterHeaderStorage, PersistentFilterStorage, StorageManager,
    };
    use crate::sync::{BlocksManager, ManagerIdentifier, SyncManagerProgress};
    use crate::test_utils::MockNetworkManager;
    use crate::types::{HashedBlock, HashedBlockHeader};
    use dashcore::bip158::BlockFilter;
    use dashcore::network::message::NetworkMessage;
    use dashcore::network::message_filter::CFilter;
    use dashcore::{Address, Header};
    use dashcore::{Block, BlockHash, Network, Transaction};
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::test_utils::{
        coinjoin_external_addresses, MockWallet, MockWalletState, MultiMockWallet, MOCK_WALLET_ID,
    };
    use key_wallet_manager::WalletManager;
    use std::net::SocketAddr;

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
            0,
        )
        .await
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
            0,
        )
        .await
    }

    /// Store `count` headers starting at `anchor`, so `get_start_height`
    /// reports `anchor`. That is the value the scan floor is read from.
    async fn anchor_headers_at(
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
        let mut manager = create_test_manager().await;
        // Floored at the anchor, so a wallet below it needs no backfill.
        manager.sync_floor = anchor;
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
            0,
        )
        .await;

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
        batch1.set_scanned_wallets(BTreeMap::from([(MOCK_WALLET_ID, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_b, 0)]));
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
        batch1.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
        manager.active_batches.insert(0, batch1);

        manager.try_commit_batches().await.unwrap();
        assert_eq!(multi.read().await.wallet_synced_height(&wallet_a), 4999);

        // Second batch starts exactly at synced_height + 1 = 5000: still
        // contiguous, so it advances too.
        let mut batch2 = FiltersBatch::new(5000, 9999, HashMap::new());
        batch2.set_pending_blocks(0);
        batch2.mark_scanned();
        batch2.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 0), (wallet_b, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 0)]));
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_b, 0)]));
        manager.active_batches.insert(200_000, batch);

        multi.write().await.wallet_mut(&wallet_b).account_generation = 1;

        manager.try_commit_batches().await.unwrap();

        assert_eq!(
            multi.read().await.wallet_synced_height(&wallet_b),
            0,
            "the floor satisfies contiguity here, so the generation guard alone must block it"
        );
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
        batch.set_scanned_wallets(BTreeMap::from([(wallet_a, 3)]));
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

        let block_30 = Block::dummy(30, vec![Transaction::dummy(&watched, 0..0, &[30])]);
        let block_50 = Block::dummy(50, vec![Transaction::dummy(&watched, 0..0, &[50])]);
        let block_60 = Block::dummy(
            60,
            vec![
                Transaction::dummy(&watched, 0..0, &[60]),
                Transaction::dummy(&derived, 0..0, &[61]),
            ],
        );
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
            0,
        )
        .await;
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
            [SyncEvent::BlocksNeeded { blocks }] if blocks.get(&key_40) == Some(&BTreeSet::from([wallet_a]))
        ));
        assert!(manager.scan_batch(100).await.unwrap().is_empty());

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let requested = |events: &[SyncEvent], key: &FilterMatchKey| {
            events.iter().find_map(|e| match e {
                SyncEvent::BlocksNeeded {
                    blocks,
                } => blocks.get(key).cloned(),
                _ => None,
            })
        };
        let block_20 = Header::dummy(20).block_hash();
        let report = |wallet_id: WalletId| SyncEvent::BlockProcessed {
            block_hash: block_20,
            height: 20,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::from([(wallet_id, vec![derived.script_pubkey()])]),
            confirmed_txids: vec![],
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

        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.reset_for_rescan(&requests).await;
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
            } => blocks.contains_key(&key),
            _ => false,
        });
        assert!(queued, "reconciliation must match the untested address before committing");
        assert!(
            manager.active_batches.contains_key(&0),
            "the batch must wait for the block it just found"
        );
    }

    /// A script the wallet starts watching only after its paying block's
    /// batch committed is matched against the committed range's stored
    /// filters when a later `BlockProcessed` carries it, and the paying
    /// block is requested. Regression for dashpay/rust-dashcore#1348.
    #[tokio::test]
    async fn test_new_scripts_rescan_committed_filters_after_commit() {
        let wallet_id: WalletId = [7; 32];
        let watched = Address::dummy(Network::Regtest, 71);
        let grown = Address::dummy(Network::Regtest, 72);
        let unrelated = Address::dummy(Network::Regtest, 73);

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

        // Stored headers and filters for the first batch's range, dense so
        // the committed rescan can load them back. Block 30 pays `grown`.
        let headers = Header::dummy_batch(0..100);
        manager
            .header_storage
            .write()
            .await
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        let mut key_30 = None;
        {
            let mut fs = manager.filter_storage.write().await;
            for height in 0..100 {
                let address = if height == 30 {
                    &grown
                } else {
                    &unrelated
                };
                let (key, filter) = filter_for_address(height, address);
                if height == 30 {
                    key_30 = Some(key);
                }
                fs.store_filter(height, &filter.content).await.unwrap();
            }
        }
        let key_30 = key_30.unwrap();

        let (key_150, filter_150) = filter_for_address(150, &watched);
        let (_, filter_30) = filter_for_address(30, &grown);
        let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_30.clone(), filter_30)]));
        batch.mark_verified();
        manager.active_batches.insert(0, batch);
        let mut batch = FiltersBatch::new(100, 199, HashMap::from([(key_150.clone(), filter_150)]));
        batch.mark_verified();
        manager.active_batches.insert(100, batch);

        assert!(manager.scan_batch(0).await.unwrap().is_empty(), "block 30 pays only `grown`");
        let events = manager.scan_batch(100).await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, SyncEvent::BlocksNeeded { blocks } if blocks.contains_key(&key_150))
            ),
            "block 150 pays the watched address"
        );

        manager.try_commit_batches().await.unwrap();
        assert_eq!(manager.progress.committed_height(), 99, "the first batch commits");
        assert!(!manager.active_batches.contains_key(&0));

        // The wallet grows by `grown` after block 30's batch committed, and
        // block 150's pass reports it.
        manager.wallet.write().await.set_scan_addresses(wallet_id, vec![watched, grown.clone()]);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let processed_150 = SyncEvent::BlockProcessed {
            block_hash: *key_150.hash(),
            height: 150,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::from([(wallet_id, vec![grown.script_pubkey()])]),
            confirmed_txids: vec![],
        };
        let mut requested = Vec::new();
        let collect = |events: &[SyncEvent], requested: &mut Vec<FilterMatchKey>| {
            for event in events {
                if let SyncEvent::BlocksNeeded {
                    blocks,
                } = event
                {
                    requested.extend(blocks.keys().cloned());
                }
            }
        };
        collect(
            &manager.handle_sync_event(&processed_150, &network).await.unwrap(),
            &mut requested,
        );
        for _ in 0..5 {
            collect(&manager.tick(&network).await.unwrap(), &mut requested);
            collect(&manager.try_process_batch().await.unwrap(), &mut requested);
        }
        assert!(
            requested.contains(&key_30),
            "block 30 in the committed range must be requested for the grown script"
        );
        assert_eq!(manager.progress.committed_height(), 99, "batch 100 waits for block 30");

        let processed_30 = SyncEvent::BlockProcessed {
            block_hash: *key_30.hash(),
            height: 30,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::new(),
            confirmed_txids: vec![],
        };
        manager.handle_sync_event(&processed_30, &network).await.unwrap();
        assert_eq!(manager.progress.committed_height(), 199);
        assert_eq!(manager.wallet.read().await.wallet_synced_height(&wallet_id), 199);
    }

    /// A script derived for a wallet ahead of `committed_height` is matched
    /// through the wallet's own checkpoint, which batches above
    /// `committed_height` skip, and its committed rescan survives the
    /// `reset_for_rescan` a wallet added mid-rescan triggers, waiting for the
    /// restarted download to store the filters that reset cleared.
    #[tokio::test]
    async fn test_committed_rescan_reaches_wallet_checkpoint_across_reset() {
        let wallet_id: WalletId = [8; 32];
        let watched = Address::dummy(Network::Regtest, 81);
        let grown = Address::dummy(Network::Regtest, 82);
        let unrelated = Address::dummy(Network::Regtest, 83);

        let mut multi = MultiMockWallet::new();
        multi.insert_wallet(
            wallet_id,
            MockWalletState {
                addresses: vec![watched.clone()],
                synced_height: 10150,
                last_processed_height: 10150,
                account_generation: 0,
            },
        );
        let mut manager = create_multi_test_manager(Arc::new(RwLock::new(multi))).await;
        manager.set_state(SyncState::Syncing);
        manager.progress.update_committed_height(10099);
        manager.progress.update_stored_height(10199);
        manager.progress.update_filter_header_tip_height(10199);

        // Blocks 7000 and 10120 pay `grown`, 10180 pays `watched`. The first
        // sync stored filters from 5000.
        anchor_headers_at(&manager.header_storage, 0, 10200).await;
        let pays = |height: u32| match height {
            7000 | 10120 => grown.clone(),
            10180 => watched.clone(),
            _ => unrelated.clone(),
        };
        let mut keys = HashMap::new();
        let mut batch_filters = HashMap::new();
        {
            let mut fs = manager.filter_storage.write().await;
            for height in 5000..10200 {
                let address = pays(height);
                let (key, filter) = filter_for_address(height, &address);
                fs.store_filter(height, &filter.content).await.unwrap();
                if address != unrelated {
                    keys.insert(height, key.clone());
                    batch_filters.insert(key, filter);
                }
            }
        }
        batch_filters.retain(|key, _| key.height() >= 10100);
        let mut batch = FiltersBatch::new(10100, 10199, batch_filters);
        batch.mark_verified();
        manager.active_batches.insert(10100, batch);

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut requested: BTreeMap<u32, usize> = BTreeMap::new();
        let collect = |events: Vec<SyncEvent>, requested: &mut BTreeMap<u32, usize>| {
            for event in events {
                if let SyncEvent::BlocksNeeded {
                    blocks,
                } = event
                {
                    for key in blocks.keys() {
                        *requested.entry(key.height()).or_default() += 1;
                    }
                }
            }
        };
        collect(manager.try_process_batch().await.unwrap(), &mut requested);
        assert_eq!(requested, BTreeMap::from([(10180, 1)]));

        // Block 10180's pass derives `grown`, and its batch commits while the
        // committed rescan still has chunks to go.
        manager
            .wallet
            .write()
            .await
            .set_scan_addresses(wallet_id, vec![watched.clone(), grown.clone()]);
        let processed = SyncEvent::BlockProcessed {
            block_hash: *keys[&10180].hash(),
            height: 10180,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::from([(wallet_id, vec![grown.script_pubkey()])]),
            confirmed_txids: vec![],
        };
        collect(manager.handle_sync_event(&processed, &network).await.unwrap(), &mut requested);
        assert_eq!(manager.progress.committed_height(), 10099, "batch 10100 waits for block 7000");
        let processed_7000 = SyncEvent::BlockProcessed {
            block_hash: *keys[&7000].hash(),
            height: 7000,
            wallets: BTreeSet::from([wallet_id]),
            new_scripts: BTreeMap::new(),
            confirmed_txids: vec![],
        };
        collect(
            manager.handle_sync_event(&processed_7000, &network).await.unwrap(),
            &mut requested,
        );
        assert_eq!(manager.progress.committed_height(), 10199);
        assert!(manager.has_committed_rescans());

        // A wallet added at height 0 rewinds the scan through `reset_for_rescan`,
        // whose `start_download` clears the filters to download from 0.
        manager.wallet.write().await.insert_wallet([9; 32], MockWalletState::default());
        for _ in 0..5 {
            collect(manager.tick(&network).await.unwrap(), &mut requested);
        }
        assert!(manager.has_committed_rescans());
        assert_eq!(requested, BTreeMap::from([(7000, 1), (10180, 1)]));

        {
            let mut fs = manager.filter_storage.write().await;
            for height in 0..10200 {
                let (_, filter) = filter_for_address(height, &pays(height));
                fs.store_filter(height, &filter.content).await.unwrap();
            }
        }
        for _ in 0..5 {
            collect(manager.tick(&network).await.unwrap(), &mut requested);
        }
        assert_eq!(requested, BTreeMap::from([(7000, 1), (10120, 1), (10180, 1)]));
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
            .handle_message(peer, NetworkMessage::CFilter(cfilter).into(), &requests)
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
        let (mut manager, headers, boundary_filter) = setup_synced_manager_at_tip().await;

        // Fully-synced boot leaves the manager in its default state.
        assert_eq!(manager.state(), SyncState::WaitForEvents);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();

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
            .handle_message(peer, NetworkMessage::CFilter(cfilter).into(), &requests)
            .await
            .unwrap();

        // A trailing tick drives any residual processing to completion.
        manager.tick(&requests).await.unwrap();

        assert_eq!(manager.progress.committed_height(), 101);
        assert_eq!(manager.state(), SyncState::Synced);
        assert!(manager.active_batches.is_empty());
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
            .handle_message(peer, NetworkMessage::CFilter(cfilter).into(), &requests)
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

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        let header_storage = manager.header_storage.clone();
        manager
            .filter_pipeline
            .send_pending(&requests, &*header_storage.read().await)
            .await
            .unwrap();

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
        assert_eq!(
            mock.released_keys().await,
            vec![RequestKey::CFilters(headers[200].block_hash())],
            "a dropped batch must not leave its request registered"
        );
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
            Some(*headers[10].hash()),
            "a tick re-requested filters that were still in flight"
        );
    }

    /// The broker settles a request when the last filter of its reply arrives, so
    /// only the manager can tell that the reply was not enough.
    #[tokio::test]
    async fn a_reply_that_leaves_its_batch_incomplete_is_requested_again() {
        let mut manager = create_anchored_test_manager(200_000, 10).await;
        manager.filter_storage.write().await.clear_filters().await.unwrap();
        manager.progress.update_stored_height(0);

        let mock = Arc::new(MockNetworkManager::new());
        let requests: Arc<dyn NetworkManager> = mock.clone();
        manager.handle_new_filter_headers(200_010, &requests).await.unwrap();
        assert_eq!(drain_getcfilters(&mock).await, 1);

        let stop_hash =
            *manager.header_storage.read().await.get_header(200_010).await.unwrap().unwrap().hash();
        let last_filter = |block_hash| {
            NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash,
                filter: vec![0; 4],
            })
            .into()
        };
        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();

        manager.handle_message(peer, last_filter(stop_hash), &requests).await.unwrap();
        assert_eq!(mock.released_keys().await, vec![RequestKey::CFilters(stop_hash)]);

        manager.tick(&requests).await.unwrap();
        assert_eq!(drain_getcfilters(&mock).await, 1, "the incomplete batch must return");

        // A stop hash that no stored header resolves cannot reach the pipeline.
        let unknown = BlockHash::dummy(7);
        assert!(manager.handle_message(peer, last_filter(unknown), &requests).await.is_err());
        assert_eq!(mock.released_keys().await.last(), Some(&RequestKey::CFilters(unknown)));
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
        manager.sync_floor = 200_000;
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
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.reset_for_rescan(&requests).await;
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
