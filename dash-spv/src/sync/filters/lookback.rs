//! Matches what a wallet starts watching against the committed filters below it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use dashcore::bip158::FilterQuery;
use dashcore::prelude::CoreBlockHeight;
use dashcore::ScriptBuf;
use key_wallet_manager::{FilterMatchKey, WalletId, WalletInterface};

use super::manager::{match_filters, FiltersManager, BATCH_PROCESSING_SIZE};
use crate::error::SyncResult;
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::filters::block_match_tracker::NO_BATCH;
use crate::sync::{SyncEvent, SyncManager, SyncState};

/// Number of committed filters a newly watched script is matched against: the blocks of
/// 336 hours, Dash Core's default mempool expiry.
pub(super) const SCRIPT_LOOKBACK: u32 = 8_064;

/// Length of a serialized outpoint, the filter element of a coin. Nothing spends or
/// names a coin below its own block, so outpoints need no lookback.
const OUTPOINT_LEN: usize = 36;

/// Returns what `wallet_id` watches apart from its coins, as the bytes a filter query
/// matches.
fn watched<W: WalletInterface>(wallet: &W, wallet_id: &WalletId) -> HashSet<Vec<u8>> {
    let scripts = wallet.scan_script_pubkeys_for(wallet_id).into_iter();
    let elements = wallet.monitored_filter_elements_for(wallet_id).into_iter();
    scripts.map(ScriptBuf::into_bytes).chain(elements.filter(|e| e.len() != OUTPOINT_LEN)).collect()
}

/// Returns the wallet's script count and account generation. Every item [`watched`]
/// returns comes from an address, so the pair changes with every added item. An address
/// that replaces another at its index does not change it.
fn growth_signal<W: WalletInterface>(wallet: &W, wallet_id: &WalletId) -> (usize, u64) {
    (wallet.monitored_script_count_for(wallet_id), wallet.wallet_account_generation(wallet_id))
}

fn filter_query(items: &HashSet<Vec<u8>>) -> FilterQuery {
    items.iter().map(Vec::as_slice).collect()
}

/// What a wallet watches, as matched against the committed filters already.
struct Watched {
    signal: (usize, u64),
    items: HashSet<Vec<u8>>,
}

impl Watched {
    fn new<W: WalletInterface>(wallet: &W, wallet_id: &WalletId) -> Self {
        Self {
            signal: growth_signal(wallet, wallet_id),
            items: watched(wallet, wallet_id),
        }
    }
}

/// Scripts that blocks derived for a wallet since its last lookback.
struct Derived {
    /// The lowest block that derived one.
    lowest: CoreBlockHeight,
    /// The wallet's `synced_height` when they were reported. The batches above it
    /// match them before they commit.
    matched_above: CoreBlockHeight,
    scripts: HashSet<Vec<u8>>,
}

/// One wallet's new items and the committed filters to match them against. The window
/// reaches [`SCRIPT_LOOKBACK`] filters below the lowest block that derived an item, or
/// below its end if that is lower.
struct Window {
    wallet_id: WalletId,
    start: CoreBlockHeight,
    end: CoreBlockHeight,
    items: HashSet<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Lookbacks {
    watched: HashMap<WalletId, Watched>,
    derived: HashMap<WalletId, Derived>,
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage, F: FilterStorage, W: WalletInterface>
    FiltersManager<H, FH, F, W>
{
    /// Takes everything the wallets watch as matched against the committed filters.
    pub(super) async fn reset_lookbacks(&mut self) {
        self.lookbacks = Lookbacks::default();
        self.track_wallets().await;
    }

    /// Takes what a wallet added since the last call watches as matched against the
    /// committed filters, and forgets removed wallets.
    pub(super) async fn track_wallets(&mut self) {
        let wallet = self.wallet.read().await;
        // Every wallet the manager holds: none can sit at `u32::MAX`.
        let wallet_ids = wallet.wallets_behind(CoreBlockHeight::MAX);
        self.lookbacks.watched.retain(|id, _| wallet_ids.contains(id));
        self.lookbacks.derived.retain(|id, _| wallet_ids.contains(id));
        for id in wallet_ids {
            self.lookbacks.watched.entry(id).or_insert_with(|| Watched::new(&*wallet, &id));
        }
    }

    /// Records that the block at `height` derived `new_scripts`, to bound the next lookback.
    pub(super) async fn note_derived(
        &mut self,
        height: CoreBlockHeight,
        new_scripts: &BTreeMap<WalletId, Vec<ScriptBuf>>,
    ) {
        if new_scripts.values().all(Vec::is_empty) {
            return;
        }
        let wallet = self.wallet.read().await;
        for (id, scripts) in new_scripts {
            // A script the last lookback saw already was matched up to the wallet's height then.
            let Some(known) = self.lookbacks.watched.get(id) else {
                continue;
            };
            let fresh = scripts.iter().map(|script| script.as_bytes().to_vec());
            let mut fresh = fresh.filter(|script| !known.items.contains(script)).peekable();
            if fresh.peek().is_none() {
                continue;
            }
            let synced = wallet.wallet_synced_height(id);
            let derived = self.lookbacks.derived.entry(*id).or_insert_with(|| Derived {
                lowest: height,
                matched_above: synced,
                scripts: HashSet::new(),
            });
            derived.lowest = derived.lowest.min(height);
            derived.matched_above = derived.matched_above.max(synced);
            derived.scripts.extend(fresh);
        }
    }

    /// Matches what the wallets started watching since the last call against the committed
    /// filters, and requests the matched blocks. A block that changes a wallet lowers its
    /// `synced_height`, and the rescan from there does the rest.
    pub(super) async fn look_back(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut grown = Vec::new();
        {
            let wallet = self.wallet.read().await;
            for id in wallet.wallets_behind(CoreBlockHeight::MAX) {
                let signal = growth_signal(&*wallet, &id);
                let Some(known) = self.lookbacks.watched.get(&id) else {
                    continue;
                };
                if known.signal == signal {
                    continue;
                }
                let items = watched(&*wallet, &id);
                let new: HashSet<_> = items.difference(&known.items).cloned().collect();
                let synced = wallet.wallet_synced_height(&id);
                grown.push((
                    id,
                    new,
                    synced,
                    Watched {
                        signal,
                        items,
                    },
                ));
            }
        }
        if grown.is_empty() {
            return Ok(vec![]);
        }

        let stored_start = self.filter_storage.read().await.filter_start_height().await;
        let lowest_stored = stored_start.unwrap_or(CoreBlockHeight::MAX);
        let stored_end = self.progress.stored_height();
        let header_start = self.header_storage.read().await.get_start_height().await.unwrap_or(0);
        let birth_height = self.wallet.read().await.earliest_required_height().await;
        // No scan reaches below this height, and the genesis block pays no wallet.
        let scan_floor = birth_height.max(header_start).max(1);
        let mut windows = Vec::new();
        let mut unstored = BTreeSet::new();
        let mut pending = HashSet::new();
        for (id, new, synced, _) in &grown {
            if new.is_empty() {
                continue;
            }
            let (anchor, end) = match self.lookbacks.derived.get(id) {
                Some(derived) if new.is_subset(&derived.scripts) => {
                    (derived.lowest, derived.matched_above.min(*synced))
                }
                Some(derived) => (derived.lowest.min(*synced), *synced),
                None => (*synced, *synced),
            };
            // The window waits for filters that are still to be stored. Below the next batch
            // to store none arrive anymore.
            if end > stored_end && end >= self.next_batch_to_store {
                pending.insert(*id);
                continue;
            }
            let wanted = (anchor + 1).saturating_sub(SCRIPT_LOOKBACK);
            let missing = wanted.max(scan_floor)..lowest_stored.min(end + 1);
            if !missing.is_empty() {
                unstored.insert((missing.start, missing.end - 1));
            }
            windows.push(Window {
                wallet_id: *id,
                start: wanted.max(lowest_stored),
                end,
                items: new.clone(),
            });
        }
        windows.retain(|window| window.start <= window.end);
        let blocks = self.match_lookback(windows).await?;
        for (start, end) in unstored {
            tracing::warn!(
                "No filters are stored for heights {}-{}: payments there to new scripts of a wallet are not found",
                start,
                end
            );
        }

        for (id, _, _, now) in grown.into_iter().filter(|(id, ..)| !pending.contains(id)) {
            self.lookbacks.watched.insert(id, now);
            self.lookbacks.derived.remove(&id);
        }
        if blocks.is_empty() {
            return Ok(vec![]);
        }
        // The blocks may have been applied before the wallet watched the new scripts.
        for (key, wallets) in &blocks {
            self.tracker.forget_processed(key, wallets);
        }
        // Not synced until the blocks are applied and any rescan they cause is done.
        if self.state() == SyncState::Synced {
            self.set_state(SyncState::Syncing);
        }
        Ok(self.request_blocks(NO_BATCH, blocks))
    }

    /// Returns the blocks within the windows that match their items, with the wallets
    /// each one matches. Overlapping windows load their filters once, a batch at a time.
    async fn match_lookback(
        &self,
        mut windows: Vec<Window>,
    ) -> SyncResult<BTreeMap<FilterMatchKey, BTreeSet<WalletId>>> {
        windows.sort_by_key(|window| window.start);
        let mut blocks = BTreeMap::new();
        let mut rest = windows.as_slice();
        while let Some(first) = rest.first() {
            let mut end = first.end;
            let overlapping = rest
                .iter()
                .take_while(|window| {
                    let overlaps = window.start <= end.saturating_add(1);
                    if overlaps {
                        end = end.max(window.end);
                    }
                    overlaps
                })
                .count();
            let (group, others) = rest.split_at(overlapping);
            rest = others;

            let union: Vec<_> =
                group.iter().flat_map(|window| window.items.iter().cloned()).collect();
            let queries: Vec<_> =
                group.iter().map(|window| (window, filter_query(&window.items))).collect();
            let found = blocks.len();
            for start in (first.start..=end).step_by(BATCH_PROCESSING_SIZE as usize) {
                let chunk_end = end.min(start + BATCH_PROCESSING_SIZE - 1);
                let filters = Arc::new(self.load_filters(start, chunk_end).await?);
                let matches =
                    match_filters(&filters, vec![], union.clone(), start.saturating_sub(1)).await;
                for key in matches {
                    let Some(filter) = filters.get(&key) else {
                        continue;
                    };
                    // A filter that cannot be decoded for a wallet counts as a match for it.
                    let wallets = queries
                        .iter()
                        .filter(|(window, query)| {
                            (window.start..=window.end).contains(&key.height())
                                && !matches!(filter.match_any(key.hash(), query), Ok(false))
                        })
                        .map(|(window, _)| window.wallet_id)
                        .collect::<BTreeSet<_>>();
                    if !wallets.is_empty() {
                        blocks.insert(key, wallets);
                    }
                }
            }
            tracing::info!(
                "Looked back over filters {}-{} for new scripts of {} wallet(s): {} matching blocks",
                first.start,
                end,
                group.len(),
                blocks.len() - found
            );
        }
        Ok(blocks)
    }
}
