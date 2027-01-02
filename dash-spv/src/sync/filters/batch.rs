use super::manager::DerivedScripts;
use dashcore::bip158::BlockFilter;
use dashcore::ScriptBuf;
use key_wallet_manager::{FilterMatchKey, WalletId};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem;
use std::sync::Arc;

/// A completed batch of compact block filters ready for verification.
///
/// Represents a contiguous range of filters that have all been received
/// and can now be verified against their expected filter headers.
/// Ordered by start_height for sequential processing.
#[derive(Debug)]
pub(super) struct FiltersBatch {
    /// Start height of this batch (inclusive).
    start_height: u32,
    /// Ending height of this batch (inclusive).
    end_height: u32,
    /// Filters of this batch, shared with the matching tasks.
    filters: Arc<HashMap<FilterMatchKey, BlockFilter>>,
    /// Whether this batch was verified already (loaded from storage).
    verified: bool,
    /// Whether this batch was scanned already.
    scanned: bool,
    /// Number of blocks still being downloaded for this batch.
    pending_blocks: u32,
    /// Wallets that were behind for this batch's height range at scan time —
    /// and therefore need their `synced_height` advanced when the batch
    /// commits — each mapped to the wallet's `account_generation` at scan
    /// time. Commit refuses to advance a wallet whose generation has changed
    /// since the scan: an account added mid-flight means the scan did not test
    /// the new account's scripts, and a rewind mid-flight reopened heights the
    /// scan skipped, so the batch cannot certify coverage for the wallet.
    /// Already-synced wallets must not be touched.
    scanned_wallets: BTreeMap<WalletId, u64>,
    /// Every script and filter element already matched against this batch's
    /// filters, per wallet, as the bytes the filters were queried with.
    tested: HashMap<WalletId, HashSet<Vec<u8>>>,
    /// Newly derived scripts still to be matched against this batch, per wallet.
    deferred_scripts: HashMap<WalletId, DerivedScripts>,
    /// Items already matched against the filters below this batch, per wallet.
    looked_back: HashMap<WalletId, HashSet<Vec<u8>>>,
}

impl FiltersBatch {
    /// Create a new batch with given filter data.
    pub(super) fn new(
        start_height: u32,
        end_height: u32,
        filters: HashMap<FilterMatchKey, BlockFilter>,
    ) -> Self {
        Self {
            start_height,
            end_height,
            filters: Arc::new(filters),
            verified: false,
            scanned: false,
            pending_blocks: 0,
            scanned_wallets: BTreeMap::new(),
            tested: HashMap::new(),
            deferred_scripts: HashMap::new(),
            looked_back: HashMap::new(),
        }
    }
    /// Start height of this batch (inclusive).
    pub(super) fn start_height(&self) -> u32 {
        self.start_height
    }
    /// Ending height of this batch (inclusive).
    pub(super) fn end_height(&self) -> u32 {
        self.end_height
    }
    /// Reference to the loaded filters map of this batch.
    pub(super) fn filters(&self) -> &HashMap<FilterMatchKey, BlockFilter> {
        &self.filters
    }
    /// Mutable reference to the loaded filters map of this batch.
    pub(super) fn filters_mut(&mut self) -> &mut HashMap<FilterMatchKey, BlockFilter> {
        Arc::make_mut(&mut self.filters)
    }
    /// The filters map, shared rather than copied, for matching on other tasks.
    pub(super) fn shared_filters(&self) -> Arc<HashMap<FilterMatchKey, BlockFilter>> {
        Arc::clone(&self.filters)
    }
    /// Returns whether this batch is verified (filters verified against their headers).
    pub(super) fn verified(&self) -> bool {
        self.verified
    }
    /// Mark this batch as verified (filters matched their expected headers).
    pub(super) fn mark_verified(&mut self) {
        self.verified = true;
    }
    /// Mark this batch as scanned (filters have been matched against the wallet addresses).
    pub(super) fn mark_scanned(&mut self) {
        self.scanned = true;
    }
    /// Returns whether this batch was scanned already.
    pub(super) fn scanned(&self) -> bool {
        self.scanned
    }
    /// Returns the number of pending blocks for this batch.
    pub(super) fn pending_blocks(&self) -> u32 {
        self.pending_blocks
    }
    /// Set the number of pending blocks for this batch.
    pub(super) fn set_pending_blocks(&mut self, count: u32) {
        self.pending_blocks = count;
    }
    /// Decrement pending blocks count, returning the new count.
    pub(super) fn decrement_pending_blocks(&mut self) -> u32 {
        self.pending_blocks = self.pending_blocks.saturating_sub(1);
        self.pending_blocks
    }
    /// Record that `items`, scripts or filter elements, have been matched
    /// against this batch's filters.
    pub(super) fn mark_tested<T: AsRef<[u8]>>(
        &mut self,
        wallet_id: WalletId,
        items: impl IntoIterator<Item = T>,
    ) {
        let tested = self.tested.entry(wallet_id).or_default();
        tested.extend(items.into_iter().map(|item| item.as_ref().to_vec()));
    }

    /// The wallet's scripts or filter elements that this batch has never been
    /// matched against.
    pub(super) fn untested<'a, T: AsRef<[u8]>>(
        &'a self,
        wallet_id: &WalletId,
        monitored: &'a [T],
    ) -> impl Iterator<Item = &'a T> {
        let tested = self.tested.get(wallet_id);
        monitored.iter().filter(move |item| tested.is_none_or(|t| !t.contains(item.as_ref())))
    }

    /// Everything the wallet has had matched against this batch.
    pub(super) fn tested(&self, wallet_id: &WalletId) -> HashSet<Vec<u8>> {
        self.tested.get(wallet_id).cloned().unwrap_or_default()
    }

    /// The wallet's tested items that are neither `known` nor looked back yet.
    pub(super) fn new_items(&self, wallet_id: &WalletId, known: &HashSet<Vec<u8>>) -> Vec<Vec<u8>> {
        let looked_back = self.looked_back.get(wallet_id);
        let tested = self.tested.get(wallet_id).into_iter().flatten();
        tested
            .filter(|item| !known.contains(*item) && looked_back.is_none_or(|l| !l.contains(*item)))
            .cloned()
            .collect()
    }

    /// Record that `items` have been matched against the filters below this batch.
    pub(super) fn mark_looked_back(&mut self, wallet_id: WalletId, items: Vec<Vec<u8>>) {
        self.looked_back.entry(wallet_id).or_default().extend(items);
    }

    /// Defer the wallet's `scripts` this batch still has to be matched against,
    /// keeping the `pass` that derived them. An unscanned batch defers
    /// nothing, since its scan matches every script the wallet watches.
    pub(super) fn defer(&mut self, wallet_id: WalletId, pass: u64, scripts: &[ScriptBuf]) {
        if !self.scanned || !self.scanned_wallets.contains_key(&wallet_id) {
            return;
        }
        let missing: HashSet<ScriptBuf> = self.untested(&wallet_id, scripts).cloned().collect();
        if !missing.is_empty() {
            let deferred = self.deferred_scripts.entry(wallet_id).or_default();
            deferred.entry(pass).or_default().extend(missing);
        }
    }

    /// Whether scripts are deferred for this batch.
    pub(super) fn has_deferred(&self) -> bool {
        !self.deferred_scripts.is_empty()
    }

    /// Take the deferred scripts for matching.
    pub(super) fn take_deferred(&mut self) -> HashMap<WalletId, DerivedScripts> {
        mem::take(&mut self.deferred_scripts)
    }

    /// Record the wallets that were behind for this batch at scan time, each
    /// with its `account_generation` snapshot.
    pub(super) fn set_scanned_wallets(&mut self, wallets: BTreeMap<WalletId, u64>) {
        self.scanned_wallets = wallets;
    }
    /// Wallets that were behind at scan time (with their generation snapshot)
    /// and must have their synced_height advanced when this batch commits.
    pub(super) fn scanned_wallets(&self) -> &BTreeMap<WalletId, u64> {
        &self.scanned_wallets
    }
}

impl PartialEq for FiltersBatch {
    fn eq(&self, other: &Self) -> bool {
        self.start_height == other.start_height
    }
}

impl Eq for FiltersBatch {}

impl PartialOrd for FiltersBatch {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FiltersBatch {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.start_height.cmp(&other.start_height)
    }
}

#[cfg(test)]
mod tests {
    use crate::sync::filters::batch::FiltersBatch;
    use dashcore::bip158::BlockFilter;
    use dashcore::Header;
    use key_wallet_manager::FilterMatchKey;
    use std::collections::{BTreeSet, HashMap};

    #[test]
    fn test_filters_batch_new() {
        let filters = HashMap::new();
        let batch = FiltersBatch::new(100, 199, filters);

        assert_eq!(batch.start_height(), 100);
        assert_eq!(batch.end_height(), 199);
        assert!(!batch.verified());
    }

    #[test]
    fn test_filters_batch_mark_verified() {
        let mut batch = FiltersBatch::new(100, 199, HashMap::new());
        assert!(!batch.verified());
        batch.mark_verified();
        assert!(batch.verified());
    }

    #[test]
    fn test_filters_batch_getters() {
        let mut filters = HashMap::new();
        let key = FilterMatchKey::new(100, Header::dummy(100).block_hash());
        filters.insert(key, BlockFilter::new(&[0x01]));

        let batch = FiltersBatch::new(100, 100, filters);

        assert_eq!(batch.start_height(), 100);
        assert_eq!(batch.end_height(), 100);
        assert_eq!(batch.filters().len(), 1);
        assert!(!batch.verified());
    }

    #[test]
    fn test_filters_batch_ordering() {
        let batch1 = FiltersBatch::new(0, 99, HashMap::new());
        let batch2 = FiltersBatch::new(100, 199, HashMap::new());
        let batch3 = FiltersBatch::new(200, 299, HashMap::new());

        let mut set = BTreeSet::new();
        set.insert(batch2);
        set.insert(batch1);
        set.insert(batch3);

        let heights: Vec<_> = set.iter().map(|b| b.start_height()).collect();
        assert_eq!(heights, vec![0, 100, 200]);
    }

    #[test]
    fn test_filters_batch_equality() {
        let batch1 = FiltersBatch::new(100, 199, HashMap::new());
        let mut filters = HashMap::new();
        filters.insert(
            FilterMatchKey::new(100, Header::dummy(100).block_hash()),
            BlockFilter::new(&[0x01]),
        );
        let batch2 = FiltersBatch::new(100, 199, filters);

        // Equal based on start_height only
        assert_eq!(batch1, batch2);
    }
}
