//! Parallel sync coordinator.
//!
//! The coordinator orchestrates all sync managers, spawning each in its own
//! tokio task for true parallel processing. It tracks aggregate progress and
//! coordinates graceful shutdown.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::{select_all, StreamExt};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::WatchStream;
use tokio_util::sync::CancellationToken;

use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::storage::{
    BlockHeaderStorage, BlockStorage, FilterHeaderStorage, FilterStorage, MetadataStorage,
};
use crate::sync::progress::ProgressPercentage;
use crate::sync::{
    BlockHeadersManager, BlocksManager, ChainLockManager, FilterHeadersManager, FiltersManager,
    InstantSendManager, ManagerIdentifier, MasternodesManager, MempoolManager, SyncEvent,
    SyncManager, SyncManagerProgress, SyncManagerTaskContext, SyncProgress,
};
use crate::SyncError;
use key_wallet_manager::WalletInterface;

const TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SYNC_EVENT_CAPACITY: usize = 10000;

/// A new sync event bus, sized by the `__fault-hooks` override when one is armed.
pub(crate) fn sync_event_bus() -> broadcast::Sender<SyncEvent> {
    #[cfg(feature = "__fault-hooks")]
    if let Some(capacity) = crate::fault_hooks::sync_event_capacity() {
        return broadcast::Sender::new(capacity);
    }
    broadcast::Sender::new(DEFAULT_SYNC_EVENT_CAPACITY)
}

/// Macro to spawn a manager if present.
macro_rules! spawn_manager {
    ($manager:expr, $network:expr, $network_events:expr, $sync_event_sender:expr, $shutdown:expr, $tasks:expr, $progress_receivers:expr) => {
        if let Some(mut manager) = $manager {
            let identifier = manager.identifier();
            let wanted_message_types = manager.wanted_message_types();
            let capped = manager.subscription($network).await;
            let message_receiver = tokio::sync::mpsc::unbounded_channel().1;
            let (progress_sender, progress_receiver) = watch::channel(manager.progress());

            tracing::info!(
                "Spawning {} task, receiving message types: {:?}",
                identifier,
                wanted_message_types
            );

            let context = SyncManagerTaskContext {
                capped,
                message_receiver,
                sync_event_sender: $sync_event_sender.clone(),
                network_event_receiver: $network_events,
                network: $network.clone(),
                shutdown: $shutdown.clone(),
                progress_sender,
            };

            $tasks.spawn(manager.run(context));
            $progress_receivers.push(progress_receiver);
        }
    };
}

/// Container for all manager instances.
pub struct Managers<H, FH, F, B, M, W>
where
    H: BlockHeaderStorage,
    FH: FilterHeaderStorage,
    F: FilterStorage,
    B: BlockStorage,
    M: MetadataStorage,
    W: WalletInterface + 'static,
{
    pub block_headers: Option<BlockHeadersManager<H, M>>,
    pub filter_headers: Option<FilterHeadersManager<H, FH>>,
    pub filters: Option<FiltersManager<H, FH, F, W>>,
    pub blocks: Option<BlocksManager<H, B, W>>,
    pub masternode: Option<MasternodesManager>,
    pub chainlock: Option<ChainLockManager<M>>,
    pub instantsend: Option<InstantSendManager>,
    pub(crate) mempool: Option<MempoolManager<W>>,
}

impl<H, FH, F, B, M, W> Default for Managers<H, FH, F, B, M, W>
where
    H: BlockHeaderStorage,
    FH: FilterHeaderStorage,
    F: FilterStorage,
    B: BlockStorage,
    M: MetadataStorage,
    W: WalletInterface + 'static,
{
    fn default() -> Self {
        Self {
            block_headers: None,
            filter_headers: None,
            filters: None,
            blocks: None,
            masternode: None,
            chainlock: None,
            instantsend: None,
            mempool: None,
        }
    }
}

impl<H, FH, F, B, M, W> Managers<H, FH, F, B, M, W>
where
    H: BlockHeaderStorage,
    FH: FilterHeaderStorage,
    F: FilterStorage,
    B: BlockStorage,
    M: MetadataStorage,
    W: WalletInterface + 'static,
{
    pub(crate) fn progress(&self) -> SyncProgress {
        let mut progress = SyncProgress::default();
        try_update_progress(self.block_headers.as_ref(), &mut progress);
        try_update_progress(self.filter_headers.as_ref(), &mut progress);
        try_update_progress(self.filters.as_ref(), &mut progress);
        try_update_progress(self.blocks.as_ref(), &mut progress);
        try_update_progress(self.masternode.as_ref(), &mut progress);
        try_update_progress(self.chainlock.as_ref(), &mut progress);
        try_update_progress(self.instantsend.as_ref(), &mut progress);
        try_update_progress(self.mempool.as_ref(), &mut progress);
        progress
    }
}

/// Sync coordinator handling the separate sync managers.
///
/// - Spawns each manager in its own tokio task
/// - Tracks and aggregates progress via watch channels
/// - Coordinates graceful shutdown
///
/// The event and progress channels live as long as the coordinator, so
/// subscribers keep receiving across runs; each [`Self::start`] runs a fresh
/// set of managers until the next [`Self::shutdown`].
pub struct SyncCoordinator {
    /// Event bus for inter-manager communication.
    sync_event_sender: broadcast::Sender<SyncEvent>,
    /// Watch channel sender for progress updates.
    progress_sender: watch::Sender<SyncProgress>,
    /// The managers' tasks, from `start` until `shutdown`.
    run: Option<SyncRun>,
}

/// The tasks spawned by one [`SyncCoordinator::start`].
struct SyncRun {
    tasks: JoinSet<SyncResult<ManagerIdentifier>>,
    shutdown: CancellationToken,
    progress_task: tokio::task::JoinHandle<()>,
}

impl SyncCoordinator {
    /// Create a stopped coordinator reporting `initial_progress`.
    pub(crate) fn new(initial_progress: SyncProgress) -> Self {
        Self {
            sync_event_sender: sync_event_bus(),
            progress_sender: watch::Sender::new(initial_progress),
            run: None,
        }
    }

    /// Subscribe to progress updates.
    pub fn subscribe_progress(&self) -> watch::Receiver<SyncProgress> {
        self.progress_sender.subscribe()
    }

    /// Subscribe to sync events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SyncEvent> {
        self.sync_event_sender.subscribe()
    }

    /// The event bus itself, for a publisher outside the managers.
    pub(crate) fn event_sender(&self) -> broadcast::Sender<SyncEvent> {
        self.sync_event_sender.clone()
    }

    /// Reset the reported progress, e.g. after the storage is wiped.
    pub(crate) fn reset_progress(&self) {
        self.progress_sender.send_replace(SyncProgress::default());
    }

    /// Start `managers` by spawning each in its own task.
    ///
    /// Each manager receives:
    /// - A message stream filtered by its subscribed types
    /// - An event bus subscription for inter-manager events
    /// - A handle to the network manager, to declare requests on
    /// - A shutdown token for graceful termination
    pub async fn start<H, FH, F, B, M, W>(
        &mut self,
        managers: Managers<H, FH, F, B, M, W>,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()>
    where
        H: BlockHeaderStorage,
        FH: FilterHeaderStorage,
        F: FilterStorage,
        B: BlockStorage,
        M: MetadataStorage,
        W: WalletInterface + 'static,
    {
        if self.run.is_some() {
            return Err(SyncError::InvalidState("SyncCoordinator already started".to_string()));
        }

        let initial_progress = managers.progress();
        tracing::info!("Initial sync progress {}", initial_progress.clone());
        self.progress_sender.send_replace(initial_progress);

        tracing::info!("Starting sync managers in separate tasks");

        let start_time = Instant::now();
        let shutdown = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let mut progress_receivers = Vec::new();

        let Managers {
            block_headers,
            filter_headers,
            filters,
            blocks,
            masternode,
            chainlock,
            instantsend,
            mempool,
        } = managers;
        let events = &self.sync_event_sender;
        // Every task's network-event receiver is taken here, before the first
        // await, so they all start at the same point of the stream. The
        // network outlives a stop, so on a restart a late `PeersUpdated` from
        // the previous run can arrive while the tasks are spawned; with an
        // await between two subscriptions it would reach one task and not the
        // next.
        let [bh_net, fh_net, f_net, b_net, mn_net, cl_net, is_net, mp_net] =
            std::array::from_fn(|_| network.events());
        spawn_manager!(block_headers, network, bh_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(
            filter_headers,
            network,
            fh_net,
            events,
            shutdown,
            tasks,
            progress_receivers
        );
        spawn_manager!(filters, network, f_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(blocks, network, b_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(masternode, network, mn_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(chainlock, network, cl_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(instantsend, network, is_net, events, shutdown, tasks, progress_receivers);
        spawn_manager!(mempool, network, mp_net, events, shutdown, tasks, progress_receivers);

        tracing::info!("All {} manager tasks spawned", progress_receivers.len());

        let progress_task = tokio::spawn(run_progress_task(
            progress_receivers,
            self.progress_sender.clone(),
            self.sync_event_sender.clone(),
            shutdown.clone(),
            start_time,
        ));

        self.run = Some(SyncRun {
            tasks,
            shutdown,
            progress_task,
        });

        Ok(())
    }

    /// Run periodic tick to check for task completion errors.
    ///
    /// Progress aggregation is handled reactively by the dedicated progress task.
    /// This method only checks for completed manager tasks (errors or early exits).
    pub async fn tick(&mut self) -> SyncResult<()> {
        let Some(run) = self.run.as_mut() else {
            return Ok(());
        };
        while let Some(result) = run.tasks.try_join_next() {
            match result {
                Ok(Ok(identifier)) => {
                    tracing::debug!("{} task completed successfully", identifier);
                }
                Ok(Err(e)) => {
                    tracing::error!("Manager task failed: {}", e);
                    return Err(e);
                }
                Err(e) => {
                    tracing::error!("Manager task panicked: {}", e);
                    return Err(SyncError::InvalidState(format!("Manager task panicked: {}", e)));
                }
            }
        }

        Ok(())
    }

    /// Gracefully shutdown all manager tasks.
    pub async fn shutdown(&mut self) -> SyncResult<()> {
        let Some(mut run) = self.run.take() else {
            return Ok(());
        };

        tracing::info!("Shutting down SyncCoordinator");

        // Signal all tasks to shutdown
        run.shutdown.cancel();

        // Wait for all manager tasks to complete with timeout
        let drain_tasks = async {
            while let Some(result) = run.tasks.join_next().await {
                match result {
                    Ok(Ok(identifier)) => {
                        tracing::debug!("{} task completed during shutdown", identifier);
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("Manager task error during shutdown: {}", e);
                    }
                    Err(e) => {
                        tracing::error!("Manager task panic during shutdown: {}", e);
                    }
                }
            }
        };

        if tokio::time::timeout(TASK_JOIN_TIMEOUT, drain_tasks).await.is_err() {
            tracing::warn!(
                "Shutdown timeout after {:?}, {} tasks may not have completed cleanly",
                TASK_JOIN_TIMEOUT,
                run.tasks.len()
            );
        }

        run.tasks.shutdown().await;

        // Wait for progress task to complete with timeout
        if tokio::time::timeout(Duration::from_secs(1), &mut run.progress_task).await.is_err() {
            tracing::warn!("Progress task did not complete within timeout");
            run.progress_task.abort();
        }

        tracing::info!("Shutdown complete");

        Ok(())
    }

    /// Get current progress.
    pub fn progress(&self) -> SyncProgress {
        self.progress_sender.borrow().clone()
    }
}

impl std::fmt::Debug for SyncCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncCoordinator")
            .field("manager_count", &self.run.as_ref().map_or(0, |run| run.tasks.len()))
            .field("progress", &*self.progress_sender.borrow())
            .finish()
    }
}

/// Reactive progress aggregation task.
///
/// Listens to all manager progress receivers and emits consolidated updates
/// immediately when any manager's progress changes.
async fn run_progress_task(
    receivers: Vec<watch::Receiver<SyncManagerProgress>>,
    progress_sender: watch::Sender<SyncProgress>,
    sync_event_sender: broadcast::Sender<SyncEvent>,
    shutdown: CancellationToken,
    sync_start_time: Instant,
) {
    let streams: Vec<_> = receivers.into_iter().map(WatchStream::from_changes).collect();

    let mut merged = select_all(streams);
    let mut progress = progress_sender.borrow().clone();
    let mut was_synced = false;
    let mut sync_cycle: u32 = 0;
    let mut cycle_start = sync_start_time;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            Some(manager_progress) = merged.next() => {
                update_progress_from_manager(&mut progress, manager_progress);

                let _ = progress_sender.send(progress.clone());

                let is_synced = progress.is_synced() && headers_lead(&progress);
                if is_synced && !was_synced {
                    let duration = cycle_start.elapsed();
                    tracing::info!("Sync complete in {:.2}s (cycle {})", duration.as_secs_f64(), sync_cycle);

                    let header_tip = progress.headers().ok().map(|h| h.current_height()).unwrap_or(0);
                    let _ = sync_event_sender.send(SyncEvent::SyncComplete { header_tip, cycle: sync_cycle });
                    sync_cycle += 1;
                } else if !is_synced && was_synced {
                    cycle_start = Instant::now();
                }
                was_synced = is_synced;
            }
        }
    }
}

/// Whether the headers' height is at or above each chain follower's. The followers hear of a new
/// tip from the header task's publication, the headers manager at its next drain: until then its
/// height lags theirs, and no `SyncComplete` names it.
fn headers_lead(progress: &SyncProgress) -> bool {
    let Ok(tip) = progress.headers().map(|h| h.current_height()) else {
        return true;
    };
    progress.filter_headers().map_or(true, |p| p.current_height() <= tip)
        && progress.filters().map_or(true, |p| p.current_height() <= tip)
        && progress.masternodes().map_or(true, |p| p.current_height() <= tip)
}

/// Update aggregate progress from a single manager's progress update.
fn update_progress_from_manager(
    progress: &mut SyncProgress,
    manager_progress: SyncManagerProgress,
) {
    match manager_progress {
        SyncManagerProgress::BlockHeaders(h) => progress.update_headers(h),
        SyncManagerProgress::FilterHeaders(fh) => progress.update_filter_headers(fh),
        SyncManagerProgress::Filters(f) => progress.update_filters(f),
        SyncManagerProgress::Blocks(b) => progress.update_blocks(b),
        SyncManagerProgress::Masternodes(m) => progress.update_masternodes(m),
        SyncManagerProgress::ChainLock(c) => progress.update_chainlocks(c),
        SyncManagerProgress::InstantSend(i) => progress.update_instantsend(i),
        SyncManagerProgress::Mempool(m) => progress.update_mempool(m),
    }
}

/// Try to merge progress from an optional manager into a SyncProgress.
fn try_update_progress(manager: Option<&impl SyncManager>, sync_progress: &mut SyncProgress) {
    if let Some(manager) = manager {
        update_progress_from_manager(sync_progress, manager.progress());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{
        BlockHeadersProgress, BlocksProgress, FilterHeadersProgress, FiltersProgress,
        MasternodesProgress, SyncState,
    };

    #[test]
    fn test_sync_progress_default() {
        let progress = SyncProgress::default();
        assert_eq!(progress.state(), SyncState::WaitForEvents);
        assert!(!progress.is_synced());
        // Fields are None by default - getters return errors
        assert!(progress.headers().is_err());
        assert!(progress.filters().is_err());
        assert!(progress.blocks().is_err());
    }

    #[test]
    fn test_sync_percentage_empty() {
        let progress = SyncProgress::default();
        // All fields are None, no active phases, so percentage is 0.0
        assert_eq!(progress.percentage(), 0.0);
    }

    #[test]
    fn test_sync_percentage_headers_only() {
        let mut progress = SyncProgress::default();

        // Create headers progress at 50%
        let mut headers_progress = BlockHeadersProgress::default();
        headers_progress.set_state(SyncState::Syncing);
        headers_progress.update_tip_height(500);
        headers_progress.update_target_height(1000);
        headers_progress.add_processed(500);
        progress.update_headers(headers_progress);

        // Only headers is active, so percentage = 0.5
        assert_eq!(progress.percentage(), 0.5);
    }

    #[test]
    fn test_sync_percentage_mixed() {
        let mut progress = SyncProgress::default();

        // Create headers progress at 75%
        let mut headers_progress = BlockHeadersProgress::default();
        headers_progress.set_state(SyncState::Syncing);
        headers_progress.update_tip_height(750);
        headers_progress.update_target_height(1000);
        headers_progress.add_processed(750);
        progress.update_headers(headers_progress);

        // Create filter headers progress at 50%
        let mut filter_headers_progress = FilterHeadersProgress::default();
        filter_headers_progress.set_state(SyncState::Syncing);
        filter_headers_progress.update_current_height(500);
        filter_headers_progress.update_target_height(1000);
        filter_headers_progress.add_processed(500);
        progress.update_filter_headers(filter_headers_progress);

        // Create filters progress at 25%
        let mut filters_progress = FiltersProgress::default();
        filters_progress.set_state(SyncState::Syncing);
        filters_progress.update_committed_height(250);
        filters_progress.update_target_height(1000);
        filters_progress.add_downloaded(250);
        progress.update_filters(filters_progress);

        // Headers 75%, filter headers 50%, filters 25%: (0.75 + 0.5 + 0.25) / 3 = 0.5
        assert_eq!(progress.percentage(), 0.5);
    }

    fn headers_at(tip: u32) -> SyncManagerProgress {
        let mut p = BlockHeadersProgress::default();
        p.set_state(SyncState::Synced);
        p.update_tip_height(tip);
        SyncManagerProgress::BlockHeaders(p)
    }

    fn filters_at(state: SyncState, committed: u32) -> SyncManagerProgress {
        let mut p = FiltersProgress::default();
        p.set_state(state);
        p.update_committed_height(committed);
        SyncManagerProgress::Filters(p)
    }

    /// DEC-2479: a post-sync block reaches the filters from the header task's publication, the
    /// headers' progress only at the manager's next drain. The `SyncComplete` for that step waits
    /// for the headers and names the new tip.
    #[tokio::test]
    async fn a_post_sync_block_completes_with_its_header_tip() {
        let (headers, headers_rx) = watch::channel(headers_at(200));
        let (filters, filters_rx) = watch::channel(filters_at(SyncState::Synced, 200));
        let (progress, mut aggregate) = watch::channel(SyncProgress::default());
        let events = broadcast::Sender::new(16);
        let mut completions = events.subscribe();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_progress_task(
            vec![headers_rx, filters_rx],
            progress,
            events,
            shutdown.clone(),
            Instant::now(),
        ));
        let mut next = async || match completions.recv().await.unwrap() {
            SyncEvent::SyncComplete {
                header_tip,
                cycle,
            } => (header_tip, cycle),
            other => panic!("{other:?}"),
        };
        let mut settle = async |committed: u32, state: SyncState| {
            aggregate
                .wait_for(|p| {
                    p.filters()
                        .is_ok_and(|f| f.committed_height() == committed && f.state() == state)
                })
                .await
                .map(drop)
                .unwrap();
        };
        headers.send_modify(|_| {});
        filters.send_modify(|_| {});
        assert_eq!(next().await, (200, 0));

        filters.send(filters_at(SyncState::Syncing, 200)).unwrap();
        settle(200, SyncState::Syncing).await;
        filters.send(filters_at(SyncState::Synced, 201)).unwrap();
        settle(201, SyncState::Synced).await;
        headers.send(headers_at(201)).unwrap();
        assert_eq!(next().await, (201, 1), "the step's completion names its tip");
        shutdown.cancel();
        task.await.unwrap();
    }

    fn filter_headers_at(tip: u32) -> SyncManagerProgress {
        let mut p = FilterHeadersProgress::default();
        p.set_state(SyncState::Synced);
        p.update_block_header_tip_height(tip);
        p.update_target_height(tip);
        p.update_current_height(tip);
        SyncManagerProgress::FilterHeaders(p)
    }

    /// The filters' progress once they have taken the filter-header tip `taken`.
    fn filters_taking(state: SyncState, committed: u32, taken: u32) -> SyncManagerProgress {
        let mut p = FiltersProgress::default();
        p.set_state(state);
        p.update_filter_header_tip_height(taken);
        p.update_target_height(taken);
        p.update_stored_height(committed);
        p.update_committed_height(committed);
        SyncManagerProgress::Filters(p)
    }

    /// The headers, filter-header and filters progress feeds of one progress task, on a
    /// current-thread runtime: the task sends a step's `SyncComplete` before it next yields, so
    /// once a step shows in the aggregate its completion, if any, is on the bus.
    struct Feeds {
        headers: watch::Sender<SyncManagerProgress>,
        filter_headers: watch::Sender<SyncManagerProgress>,
        filters: watch::Sender<SyncManagerProgress>,
        aggregate: watch::Receiver<SyncProgress>,
        completions: broadcast::Receiver<SyncEvent>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Feeds {
        /// All three managers synced at `tip`, past the first completion.
        async fn synced_at(tip: u32) -> Self {
            let (headers, headers_rx) = watch::channel(headers_at(tip));
            let (filter_headers, filter_headers_rx) = watch::channel(filter_headers_at(tip));
            let (filters, filters_rx) = watch::channel(filters_taking(SyncState::Synced, tip, tip));
            let (progress, aggregate) = watch::channel(SyncProgress::default());
            let events = broadcast::Sender::new(16);
            let completions = events.subscribe();
            let shutdown = CancellationToken::new();
            let task = tokio::spawn(run_progress_task(
                vec![headers_rx, filter_headers_rx, filters_rx],
                progress,
                events,
                shutdown.clone(),
                Instant::now(),
            ));
            let mut feeds = Self {
                headers,
                filter_headers,
                filters,
                aggregate,
                completions,
                shutdown,
                task,
            };
            for feed in [&feeds.headers, &feeds.filter_headers, &feeds.filters] {
                feed.send_modify(|_| {});
            }
            feeds.aggregate.wait_for(SyncProgress::is_synced).await.map(drop).unwrap();
            assert_eq!(feeds.completed(), vec![(tip, 0)]);
            feeds
        }

        /// Publish `progress` on its manager's feed and wait until the aggregate shows it.
        async fn step(&mut self, progress: SyncManagerProgress) {
            let feed = match progress {
                SyncManagerProgress::BlockHeaders(_) => &self.headers,
                SyncManagerProgress::FilterHeaders(_) => &self.filter_headers,
                SyncManagerProgress::Filters(_) => &self.filters,
                other => panic!("no feed for {other:?}"),
            };
            feed.send(progress.clone()).unwrap();
            self.aggregate
                .wait_for(|aggregate| {
                    let mut with = aggregate.clone();
                    update_progress_from_manager(&mut with, progress.clone());
                    with == *aggregate
                })
                .await
                .map(drop)
                .unwrap();
        }

        /// The completions on the bus so far, as `(header_tip, cycle)`.
        fn completed(&mut self) -> Vec<(u32, u32)> {
            let mut completed = Vec::new();
            while let Ok(event) = self.completions.try_recv() {
                if let SyncEvent::SyncComplete {
                    header_tip,
                    cycle,
                } = event
                {
                    completed.push((header_tip, cycle));
                }
            }
            completed
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    /// BL-1226: the filters take a new filter-header tip from `FilterHeadersStored` in their own
    /// task, after the filter-header manager has published its progress at that tip. Until then
    /// they read synced at the old tip, so once the headers reach the block too every manager
    /// reads synced: no `SyncComplete` is due while the filters have not taken the tip
    /// (router-run.log:467-477 of S5Pb d4).
    #[tokio::test]
    async fn no_sync_complete_before_the_filters_take_the_new_filter_header_tip() {
        let mut feeds = Feeds::synced_at(200).await;
        feeds.step(filter_headers_at(201)).await;
        feeds.step(headers_at(201)).await;
        assert_eq!(
            feeds.completed(),
            vec![],
            "a SyncComplete while the filters' tip is 200 and the filter headers' is 201"
        );
        feeds.stop().await;
    }

    /// BL-1226, BL-1185: the order above, then the filters take the tip and complete it. One
    /// block gives one `SyncComplete`, not an early one and a second once the filters catch up.
    #[tokio::test]
    async fn one_block_after_the_sync_gives_one_sync_complete() {
        let mut feeds = Feeds::synced_at(200).await;
        feeds.step(filter_headers_at(201)).await;
        feeds.step(headers_at(201)).await;
        feeds.step(filters_taking(SyncState::Syncing, 200, 201)).await;
        feeds.step(filters_taking(SyncState::Synced, 201, 201)).await;
        assert_eq!(feeds.completed(), vec![(201, 1)], "one block, one completion");
        feeds.stop().await;
    }

    /// BL-1226 control: the filters take the new tip before the headers reach the block
    /// (legacy-run.log:462-527 of S5Pb d4). One `SyncComplete`, once the filters complete it.
    #[tokio::test]
    async fn filters_taking_the_tip_before_the_headers_give_one_sync_complete() {
        let mut feeds = Feeds::synced_at(200).await;
        feeds.step(filter_headers_at(201)).await;
        feeds.step(filters_taking(SyncState::Syncing, 200, 201)).await;
        feeds.step(headers_at(201)).await;
        assert_eq!(feeds.completed(), vec![]);
        feeds.step(filters_taking(SyncState::Synced, 201, 201)).await;
        assert_eq!(feeds.completed(), vec![(201, 1)]);
        feeds.stop().await;
    }

    /// The aggregate with the headers and filter headers synced at `tip` and, when `filters` is
    /// given, the filters synced with that height committed. `None` is filters off.
    fn synced_with_filters_at(tip: u32, filters: Option<u32>) -> SyncProgress {
        let mut progress = SyncProgress::default();
        update_progress_from_manager(&mut progress, headers_at(tip));
        if let Some(committed) = filters {
            update_progress_from_manager(&mut progress, filter_headers_at(tip));
            let synced = filters_taking(SyncState::Synced, committed, committed);
            update_progress_from_manager(&mut progress, synced);
        }
        progress
    }

    /// BL-1226: the published state, which the FFI `is_synced` reads, is not synced while the
    /// filters are below the filter headers' tip, whatever order the progress arrived in.
    #[test]
    fn the_aggregate_is_not_synced_while_the_filters_are_below_the_filter_header_tip() {
        let progress = synced_with_filters_at(201, Some(200));
        assert!(!progress.is_synced(), "is_synced with the filters at 200, filter headers at 201");
        assert_eq!(progress.state(), SyncState::Syncing, "state() with the filters at 200");
    }

    /// BL-1226 control: the filters at the filter headers' tip read synced.
    #[test]
    fn the_aggregate_is_synced_with_the_filters_at_the_filter_header_tip() {
        let progress = synced_with_filters_at(201, Some(201));
        assert!(progress.is_synced());
        assert_eq!(progress.state(), SyncState::Synced);
    }

    /// BL-1226 control: the filter headers and filters at or above the headers read synced, as
    /// when the filter-header progress is published before the headers'.
    #[test]
    fn the_aggregate_is_synced_with_the_filter_sync_above_the_headers() {
        let mut progress = SyncProgress::default();
        update_progress_from_manager(&mut progress, headers_at(201));
        update_progress_from_manager(&mut progress, filter_headers_at(202));
        update_progress_from_manager(&mut progress, filters_taking(SyncState::Synced, 202, 202));
        assert!(progress.is_synced(), "is_synced with the filter sync at 202, headers at 201");
        assert_eq!(progress.state(), SyncState::Synced, "state() with the filter sync at 202");
    }

    /// BL-1226 control: with filters off, the headers alone read synced.
    #[test]
    fn the_aggregate_with_filters_off_is_synced_from_the_headers() {
        let progress = synced_with_filters_at(201, None);
        assert!(progress.filter_headers().is_err() && progress.filters().is_err());
        assert!(progress.is_synced());
        assert_eq!(progress.state(), SyncState::Synced);
    }

    /// BL-1226: block 202's headers arrive while the filters finish 201, before 202's filter
    /// header. Once the filters commit 201 every manager reads synced, but 202 has no filter
    /// header or filter yet: one `SyncComplete` for 202, once the filters commit it.
    #[tokio::test]
    async fn the_next_blocks_headers_before_its_filter_header_give_one_sync_complete() {
        let mut feeds = Feeds::synced_at(200).await;
        feeds.step(filter_headers_at(201)).await;
        feeds.step(filters_taking(SyncState::Syncing, 200, 201)).await;
        feeds.step(headers_at(201)).await;
        feeds.step(headers_at(202)).await;
        feeds.step(filters_taking(SyncState::Synced, 201, 201)).await;
        assert_eq!(
            feeds.completed(),
            vec![],
            "a SyncComplete with the headers at 202 and the filter headers at 201"
        );
        feeds.step(filter_headers_at(202)).await;
        feeds.step(filters_taking(SyncState::Syncing, 201, 202)).await;
        feeds.step(filters_taking(SyncState::Synced, 202, 202)).await;
        assert_eq!(feeds.completed(), vec![(202, 1)], "one completion for 202");
        feeds.stop().await;
    }

    /// BL-1226 control: a client without filter sync reads synced with the headers ahead of the
    /// blocks and masternodes, as before.
    #[test]
    fn without_filter_sync_the_headers_ahead_read_synced() {
        let mut progress = SyncProgress::default();
        update_progress_from_manager(&mut progress, headers_at(201));
        let mut blocks = BlocksProgress::default();
        blocks.set_state(SyncState::Synced);
        blocks.update_last_processed(200);
        update_progress_from_manager(&mut progress, SyncManagerProgress::Blocks(blocks));
        let mut masternodes = MasternodesProgress::default();
        masternodes.set_state(SyncState::Synced);
        masternodes.update_current_height(200);
        update_progress_from_manager(&mut progress, SyncManagerProgress::Masternodes(masternodes));
        assert!(progress.filter_headers().is_err() && progress.filters().is_err());
        assert!(progress.is_synced());
        assert_eq!(progress.state(), SyncState::Synced);
    }

    /// BL-1226 control: the headers reach the block first, then the filter headers, then the
    /// filters take the tip and complete it. One `SyncComplete`, once the filters complete it.
    #[tokio::test]
    async fn headers_before_the_filter_headers_give_one_sync_complete() {
        let mut feeds = Feeds::synced_at(200).await;
        feeds.step(headers_at(201)).await;
        feeds.step(filter_headers_at(201)).await;
        feeds.step(filters_taking(SyncState::Syncing, 200, 201)).await;
        assert_eq!(feeds.completed(), vec![]);
        feeds.step(filters_taking(SyncState::Synced, 201, 201)).await;
        assert_eq!(feeds.completed(), vec![(201, 1)]);
        feeds.stop().await;
    }
}
