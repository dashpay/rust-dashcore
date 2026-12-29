use crate::error::{MasternodeListNotCurrentError, SyncError, SyncResult};
use crate::sync::{
    BlockHeadersProgress, BlocksProgress, ChainLockProgress, FilterHeadersProgress,
    FiltersProgress, InstantSendProgress, MasternodesProgress, MempoolProgress,
};
use dashcore::prelude::CoreBlockHeight;
use dashcore::Network;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Another block can arrive while the diff for the first is in flight.
const MASTERNODE_LIST_TIP_TOLERANCE: CoreBlockHeight = 2;

/// Matches Dash Core's two-hour `MAX_FUTURE_BLOCK_TIME` on mainnet and testnet.
const MAX_FUTURE_TIP_SKEW: Duration = Duration::from_secs(2 * 60 * 60);

// Testnet can have longer gaps between blocks. Devnet and regtest mine on demand.
fn max_tip_age(network: Network) -> Option<Duration> {
    match network {
        Network::Mainnet => Some(Duration::from_secs(30 * 60)),
        Network::Testnet => Some(Duration::from_secs(2 * 60 * 60)),
        Network::Devnet | Network::Regtest => None,
    }
}

/// Overall state of the parallel sync system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncState {
    #[default]
    WaitForEvents,
    WaitingForConnections,
    Syncing,
    Synced,
    Error,
}

/// Aggregate progress for all managers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncProgress {
    /// Headers synchronization progress.
    headers: Option<BlockHeadersProgress>,
    /// Filter headers synchronization progress.
    filter_headers: Option<FilterHeadersProgress>,
    /// Filters synchronization progress.
    filters: Option<FiltersProgress>,
    /// Blocks synchronization progress.
    blocks: Option<BlocksProgress>,
    /// Masternodes synchronization progress.
    masternodes: Option<MasternodesProgress>,
    /// ChainLock synchronization progress.
    chainlocks: Option<ChainLockProgress>,
    /// InstantSend synchronization progress.
    instantsend: Option<InstantSendProgress>,
    /// Mempool monitoring progress.
    mempool: Option<MempoolProgress>,
}

impl SyncProgress {
    /// Get the overall sync state.
    ///
    /// Returns the most progressed state among all managers,
    /// or WaitForEvents if no managers have started. With every manager synced but the filter
    /// headers below the headers' height or the filters below the filter headers', it is `Syncing`.
    pub fn state(&self) -> SyncState {
        let states = self.manager_states();

        if states.is_empty() {
            return SyncState::WaitForEvents;
        }

        // Return the "most progressed" state
        // Priority: Error > Syncing > WaitingForConnections > Synced > WaitForEvents
        if states.contains(&SyncState::Error) {
            return SyncState::Error;
        }
        if states.contains(&SyncState::Syncing) {
            return SyncState::Syncing;
        }
        if states.contains(&SyncState::WaitingForConnections) {
            return SyncState::WaitingForConnections;
        }
        if states.iter().all(|s| *s == SyncState::Synced) {
            return if self.filter_sync_caught_up() {
                SyncState::Synced
            } else {
                SyncState::Syncing
            };
        }
        SyncState::WaitForEvents
    }

    /// Check if all managers are idle (sync complete): every manager synced and, with filters
    /// on, the filter headers up to the headers' height and the filters up to the filter headers'.
    /// The masternode list can still lag the tip, since the masternodes stay `Synced` while they
    /// fetch a newer one. Use
    /// [`check_masternode_list`](crate::DashSpvClient::check_masternode_list) to check the list.
    pub fn is_synced(&self) -> bool {
        let states = self.manager_states();

        // Not synced if no managers have reported yet
        if states.is_empty() {
            return false;
        }

        states.iter().all(|state| *state == SyncState::Synced) && self.filter_sync_caught_up()
    }

    /// Checks sync state and list lag. Devnet and regtest mine on demand, so neither
    /// the age nor the future skew of their tip affects freshness.
    pub(crate) fn check_masternode_list(
        &self,
        network: Network,
        now: SystemTime,
    ) -> Result<(), MasternodeListNotCurrentError> {
        let masternodes =
            self.masternodes.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        let headers = self
            .headers
            .as_ref()
            .filter(|headers| {
                headers.state() == SyncState::Synced && masternodes.state() == SyncState::Synced
            })
            .ok_or(MasternodeListNotCurrentError::Syncing)?;

        // Each manager reports a new tip at its own time.
        let header_tip = headers.tip_height().max(masternodes.block_header_tip_height());
        let list_height = masternodes.current_height();
        if list_height.saturating_add(MASTERNODE_LIST_TIP_TOLERANCE) < header_tip {
            return Err(MasternodeListNotCurrentError::BehindTip {
                list_height,
                header_tip,
            });
        }

        let Some(max_age) = max_tip_age(network) else {
            return Ok(());
        };
        // Only the header manager reports a timestamp. Block times need not increase with height.
        let tip_time = headers.tip_time();
        let mined_at = UNIX_EPOCH + Duration::from_secs(tip_time.into());
        let stale = match now.duration_since(mined_at) {
            Ok(age) => age > max_age,
            Err(skew) => skew.duration() > MAX_FUTURE_TIP_SKEW,
        };
        if stale {
            return Err(MasternodeListNotCurrentError::TipStale {
                tip_time,
            });
        }
        Ok(())
    }

    /// Whether the filter headers reach the headers' height and the filters the filter headers'.
    /// Each reaches a new tip after the one before it, so all can read synced with one behind. A
    /// pair with either absent counts as reached.
    fn filter_sync_caught_up(&self) -> bool {
        let reached =
            |low: Option<u32>, high: Option<u32>| low.zip(high).is_none_or(|(l, h)| l >= h);
        let headers = self.headers.as_ref().map(|p| p.current_height());
        let filter_headers = self.filter_headers.as_ref().map(|p| p.current_height());
        let filters = self.filters.as_ref().map(|p| p.committed_height());
        reached(filter_headers, headers) && reached(filters, filter_headers)
    }

    /// Returns the states of the managers that reported, in a fixed manager order.
    pub(crate) fn manager_states(&self) -> Vec<SyncState> {
        [
            self.headers.as_ref().map(|h| h.state()),
            self.filter_headers.as_ref().map(|f| f.state()),
            self.filters.as_ref().map(|f| f.state()),
            self.blocks.as_ref().map(|b| b.state()),
            self.masternodes.as_ref().map(|m| m.state()),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Get overall completion percentage (0.0 to 1.0).
    ///
    /// Only managers that are active contribute to the average.
    pub fn percentage(&self) -> f64 {
        let percentages: Vec<f64> = [
            self.headers.as_ref().map(|h| h.percentage()),
            self.filter_headers.as_ref().map(|f| f.percentage()),
            self.filters.as_ref().map(|f| f.percentage()),
        ]
        .into_iter()
        .flatten()
        .collect();

        if percentages.is_empty() {
            return 0.0;
        }
        percentages.iter().sum::<f64>() / percentages.len() as f64
    }

    pub fn headers(&self) -> SyncResult<&BlockHeadersProgress> {
        self.headers
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("BlockHeadersManager not started".into()))
    }

    pub fn filter_headers(&self) -> SyncResult<&FilterHeadersProgress> {
        self.filter_headers
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("FilterHeadersManager not started".into()))
    }

    pub fn filters(&self) -> SyncResult<&FiltersProgress> {
        self.filters
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("FiltersManager not started".into()))
    }

    pub fn blocks(&self) -> SyncResult<&BlocksProgress> {
        self.blocks
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("BlocksManager not started".into()))
    }

    pub fn masternodes(&self) -> SyncResult<&MasternodesProgress> {
        self.masternodes
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("MasternodeListManager not started".into()))
    }

    pub fn chainlocks(&self) -> SyncResult<&ChainLockProgress> {
        self.chainlocks
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("ChainLocksManager not started".into()))
    }

    pub fn instantsend(&self) -> SyncResult<&InstantSendProgress> {
        self.instantsend
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("InstantSendManager not started".into()))
    }

    pub fn mempool(&self) -> SyncResult<&MempoolProgress> {
        self.mempool
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("MempoolManager not started".into()))
    }

    pub fn update_headers(&mut self, progress: BlockHeadersProgress) {
        let updated_headers = Some(progress);
        if self.headers != updated_headers {
            self.headers = updated_headers;
        }
    }

    pub fn update_filter_headers(&mut self, progress: FilterHeadersProgress) {
        let updated_filter_headers = Some(progress);
        if self.filter_headers != updated_filter_headers {
            self.filter_headers = updated_filter_headers;
        }
    }

    /// Update filters progress.
    pub fn update_filters(&mut self, progress: FiltersProgress) {
        let updated_filters = Some(progress);
        if self.filters != updated_filters {
            self.filters = updated_filters;
        }
    }

    /// Update blocks progress.
    pub fn update_blocks(&mut self, progress: BlocksProgress) {
        let updated_blocks = Some(progress);
        if self.blocks != updated_blocks {
            self.blocks = updated_blocks;
        }
    }

    /// Update masternodes progress.
    pub fn update_masternodes(&mut self, progress: MasternodesProgress) {
        let updated_masternodes = Some(progress);
        if self.masternodes != updated_masternodes {
            self.masternodes = updated_masternodes;
        }
    }

    /// Update chainlock progress.
    pub fn update_chainlocks(&mut self, progress: ChainLockProgress) {
        let updated_chainlocks = Some(progress);
        if self.chainlocks != updated_chainlocks {
            self.chainlocks = updated_chainlocks;
        }
    }

    /// Update instantsend progress.
    pub fn update_instantsend(&mut self, progress: InstantSendProgress) {
        let updated_instantsend = Some(progress);
        if self.instantsend != updated_instantsend {
            self.instantsend = updated_instantsend;
        }
    }

    /// Update mempool progress.
    pub fn update_mempool(&mut self, progress: MempoolProgress) {
        let updated_mempool = Some(progress);
        if self.mempool != updated_mempool {
            self.mempool = updated_mempool;
        }
    }
}

impl fmt::Display for SyncProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f)?;
        if let Some(h) = &self.headers {
            writeln!(f, "  Headers:        {}", h)?;
        }
        if let Some(fh) = &self.filter_headers {
            writeln!(f, "  Filter Headers: {}", fh)?;
        }
        if let Some(fl) = &self.filters {
            writeln!(f, "  Filters:        {}", fl)?;
        }
        if let Some(b) = &self.blocks {
            writeln!(f, "  Blocks:         {}", b)?;
        }
        if let Some(m) = &self.masternodes {
            writeln!(f, "  Masternodes:    {}", m)?;
        }
        if let Some(c) = &self.chainlocks {
            writeln!(f, "  ChainLocks:     {}", c)?;
        }
        if let Some(i) = &self.instantsend {
            writeln!(f, "  InstantSend:    {}", i)?;
        }
        if let Some(m) = &self.mempool {
            writeln!(f, "  Mempool:        {}", m)?;
        }
        Ok(())
    }
}

/// A trait that provides methods for calculating progress as a percentage from a current height
/// towards a target height.
pub trait ProgressPercentage {
    /// Get the target height used for calculating progress.
    fn target_height(&self) -> CoreBlockHeight;
    /// Get the current height used for calculating progress.
    fn current_height(&self) -> CoreBlockHeight;
    /// Get the number of heights below the stored ones still to sync.
    fn missing_below(&self) -> CoreBlockHeight {
        0
    }
    /// Get completion percentage (0.0 to 1.0).
    fn percentage(&self) -> f64 {
        if self.target_height() == 0 {
            return 0.0;
        }
        let done = self.current_height().saturating_sub(self.missing_below());
        (done as f64 / self.target_height() as f64).min(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MasternodeListNotCurrentError::{BehindTip, Syncing};
    use SyncState::{Error, Synced, WaitForEvents, WaitingForConnections};

    const TIP: CoreBlockHeight = 1_000;
    const TIP_TIME: u32 = 1_800_000_000;

    fn progress(
        headers: SyncState,
        masternodes: SyncState,
        header_tip: CoreBlockHeight,
        list_height: CoreBlockHeight,
    ) -> SyncProgress {
        let mut header_progress = BlockHeadersProgress::default();
        header_progress.set_state(headers);
        header_progress.update_tip_height(header_tip);
        header_progress.update_tip_time(TIP_TIME);
        let mut masternode_progress = MasternodesProgress::default();
        masternode_progress.set_state(masternodes);
        masternode_progress.update_block_header_tip_height(TIP);
        masternode_progress.update_current_height(list_height);
        let mut progress = SyncProgress::default();
        progress.update_headers(header_progress);
        progress.update_masternodes(masternode_progress);
        progress
    }

    fn at(age_secs: i32) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(TIP_TIME.checked_add_signed(age_secs).unwrap().into())
    }

    #[test]
    fn a_masternode_list_is_current_only_while_synced_and_near_the_tip() {
        for (header_tip, list_height, behind) in [
            (TIP, TIP, None),
            (TIP, TIP - 2, None),
            (TIP, TIP - 3, Some(TIP)),
            // The header manager reports a new tip first.
            (TIP + 3, TIP, Some(TIP + 3)),
            // The masternode manager reports it first.
            (TIP - 1, TIP - 3, Some(TIP)),
        ] {
            let expected = match behind {
                Some(header_tip) => Err(BehindTip {
                    list_height,
                    header_tip,
                }),
                None => Ok(()),
            };
            assert_eq!(
                progress(Synced, Synced, header_tip, list_height)
                    .check_masternode_list(Network::Mainnet, at(0)),
                expected,
                "headers at {header_tip}, list at {list_height}"
            );
        }

        for state in [WaitForEvents, WaitingForConnections, SyncState::Syncing, Error] {
            for (headers, masternodes) in [(state, Synced), (Synced, state)] {
                assert_eq!(
                    progress(headers, masternodes, TIP, TIP - 3)
                        .check_masternode_list(Network::Mainnet, at(30 * 60 + 1)),
                    Err(Syncing),
                    "headers {headers:?}, masternodes {masternodes:?}"
                );
            }
        }
    }

    #[test]
    fn a_masternode_list_ages_with_the_header_tip() {
        let stale = Err(MasternodeListNotCurrentError::TipStale {
            tip_time: TIP_TIME,
        });
        let year = 365 * 24 * 60 * 60;
        // With the header manager one block behind, the age is that of its own header.
        let synced = [TIP, TIP - 1].map(|header_tip| progress(Synced, Synced, header_tip, TIP));
        for (network, age, expected) in [
            (Network::Mainnet, 30 * 60 - 1, Ok(())),
            (Network::Mainnet, 30 * 60, Ok(())),
            (Network::Mainnet, 30 * 60 + 1, stale),
            (Network::Mainnet, -(2 * 60 * 60), Ok(())),
            (Network::Mainnet, -(2 * 60 * 60 + 1), stale),
            (Network::Testnet, 2 * 60 * 60, Ok(())),
            (Network::Testnet, 2 * 60 * 60 + 1, stale),
            (Network::Testnet, -(2 * 60 * 60), Ok(())),
            (Network::Testnet, -(2 * 60 * 60 + 1), stale),
            (Network::Devnet, year, Ok(())),
            (Network::Devnet, -year, Ok(())),
            (Network::Regtest, year, Ok(())),
            (Network::Regtest, -year, Ok(())),
        ] {
            for progress in &synced {
                assert_eq!(
                    progress.check_masternode_list(network, at(age)),
                    expected,
                    "{network} at {age}"
                );
            }
        }

        let behind = progress(Synced, Synced, TIP, TIP - 3);
        assert!(matches!(
            behind.check_masternode_list(Network::Mainnet, at(year)),
            Err(MasternodeListNotCurrentError::BehindTip { .. })
        ));
    }
}
