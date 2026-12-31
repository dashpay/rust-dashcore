use crate::sync::progress::ProgressPercentage;
use crate::sync::SyncState;
use std::fmt;
use std::time::Instant;

/// Progress for filters synchronization.
#[derive(Debug, Clone, PartialEq)]
pub struct FiltersProgress {
    /// Current sync state.
    state: SyncState,
    /// Height up to which all filter batches have been fully committed to wallet.
    committed_height: u32,
    /// Tip height of the filter storage (how far filters have been downloaded/stored).
    stored_height: u32,
    /// Number of heights between the scan start and the lowest stored filter. The scan starts
    /// once they are stored.
    missing_below: u32,
    /// The most heights that were missing below the stored filters in the running scan.
    backfill: u32,
    /// Target height (peer's best height). Used for progress display.
    target_height: u32,
    /// The tip height of the filter header storage (the download limit for filters).
    /// Filters can only be downloaded up to this height.
    filter_header_tip_height: u32,
    /// Number of filters downloaded in the current sync session.
    downloaded: u32,
    /// Number of filters processed in the current sync session.
    processed: u32,
    /// Number of filters matched in the current sync session.
    matched: u32,
    /// The last time a filter was stored to disk or the last manager state change.
    last_activity: Instant,
}

impl Default for FiltersProgress {
    fn default() -> Self {
        Self {
            state: Default::default(),
            committed_height: 0,
            stored_height: 0,
            missing_below: 0,
            backfill: 0,
            target_height: 0,
            filter_header_tip_height: 0,
            downloaded: 0,
            processed: 0,
            matched: 0,
            last_activity: Instant::now(),
        }
    }
}

impl FiltersProgress {
    /// Get the current sync state.
    pub fn state(&self) -> SyncState {
        self.state
    }

    /// Get the committed height (all batches up to this height fully processed).
    ///
    /// It stands still while filters below the stored ones are filled in. `processed`,
    /// `last_activity`, `missing_below` and `percentage` move meanwhile.
    pub fn committed_height(&self) -> u32 {
        self.committed_height
    }

    /// Get the stored height (tip of filter storage).
    pub fn stored_height(&self) -> u32 {
        self.stored_height
    }

    /// Get the filter header tip height (the download limit for filters).
    pub fn filter_header_tip_height(&self) -> u32 {
        self.filter_header_tip_height
    }

    /// Number of filters downloaded in the current sync session.
    pub fn downloaded(&self) -> u32 {
        self.downloaded
    }

    /// Number of filters processed in the current sync session.
    pub fn processed(&self) -> u32 {
        self.processed
    }

    /// Number of filters matched in the current sync session.
    pub fn matched(&self) -> u32 {
        self.matched
    }

    /// The last time a filter was stored to disk or the last manager state change.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// Update the sync state and bump the last activity time.
    pub fn set_state(&mut self, state: SyncState) {
        self.state = state;
        self.bump_last_activity();
    }

    /// Update the committed height (all batches up to this height fully processed).
    pub fn update_committed_height(&mut self, height: u32) {
        self.committed_height = height;
        self.bump_last_activity();
    }

    /// Update the stored height (tip of filter storage).
    pub fn update_stored_height(&mut self, height: u32) {
        self.stored_height = height;
        self.bump_last_activity();
    }

    /// Forget what was filled in below the stored filters, as a new scan starts.
    pub(super) fn reset_backfill(&mut self) {
        self.missing_below = 0;
        self.backfill = 0;
    }

    /// Update how many heights the scan start is below the lowest stored filter.
    pub(super) fn update_missing_below(&mut self, count: u32) {
        self.missing_below = count;
        self.backfill = self.backfill.max(count);
        self.bump_last_activity();
    }

    /// Update the target height (peer's best height, for progress display).
    /// Only updates if the new height is greater than the current target (monotonic increase).
    pub fn update_target_height(&mut self, height: u32) {
        if height > self.target_height {
            self.target_height = height;
            self.bump_last_activity();
        }
    }

    /// Update the filter header tip height (called when new filter headers are stored).
    /// Only updates if the new height is greater than the current tip (monotonic increase).
    pub fn update_filter_header_tip_height(&mut self, height: u32) {
        if height > self.filter_header_tip_height {
            self.filter_header_tip_height = height;
            self.bump_last_activity();
        }
    }

    /// Add a number to the downloaded counter.
    pub fn add_downloaded(&mut self, count: u32) {
        self.downloaded += count;
        self.bump_last_activity();
    }

    /// Add a number to the processed counter.
    pub fn add_processed(&mut self, count: u32) {
        self.processed += count;
        self.bump_last_activity();
    }

    /// Add a number to the matched counter.
    pub fn add_matched(&mut self, count: u32) {
        self.matched += count;
        self.bump_last_activity();
    }

    /// Bump the last activity time.
    pub fn bump_last_activity(&mut self) {
        self.last_activity = Instant::now();
    }
}

impl fmt::Display for FiltersProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pct = self.percentage() * 100.0;
        write!(
            f,
            "{:?} {}/{} ({:.1}%) stored:{}, downloaded: {}, processed: {}, matched: {}, last_activity: {}s",
            self.state,
            self.committed_height,
            self.target_height,
            pct,
            self.stored_height,
            self.downloaded,
            self.processed,
            self.matched,
            self.last_activity.elapsed().as_secs(),
        )
    }
}

impl ProgressPercentage for FiltersProgress {
    fn missing_below(&self) -> u32 {
        self.missing_below
    }
    fn target_height(&self) -> u32 {
        self.target_height
    }
    fn current_height(&self) -> u32 {
        self.committed_height
    }
    /// The heights filled in below the stored filters count beside the scanned ones, so that it
    /// rises while the scan waits for them.
    fn percentage(&self) -> f64 {
        if self.target_height == 0 {
            return 0.0;
        }
        let done = self.committed_height + self.backfill.saturating_sub(self.missing_below);
        (done as f64 / (self.target_height + self.backfill) as f64).min(1.0)
    }
}
