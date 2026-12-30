use crate::error::{StorageError, SyncResult};
use crate::network::{InboundMessage, MessageType, NetworkEvent, NetworkManager};
use crate::sync::{
    BlockHeadersProgress, BlocksProgress, ChainLockProgress, FilterHeadersProgress,
    FiltersProgress, InstantSendProgress, ManagerIdentifier, MasternodesProgress, MempoolProgress,
    SyncEvent, SyncState,
};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::SyncError;

/// Contains a trait for event-driven sync managers.
///
/// Each manager is responsible for a specific sync task (headers, filters, blocks, etc.)
/// and communicates with other managers via events. Managers progress independently and
/// catch up to each other as events flow between them.
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::watch;
use tokio::time::interval;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, PartialEq)]
pub enum SyncManagerProgress {
    BlockHeaders(BlockHeadersProgress),
    FilterHeaders(FilterHeadersProgress),
    Filters(FiltersProgress),
    Blocks(BlocksProgress),
    Masternodes(MasternodesProgress),
    ChainLock(ChainLockProgress),
    InstantSend(InstantSendProgress),
    Mempool(MempoolProgress),
}

pub type Inbound = (SocketAddr, Arc<InboundMessage>);

pub struct SyncManagerTaskContext {
    pub(super) message_receiver: UnboundedReceiver<Inbound>,
    pub(super) sync_event_sender: broadcast::Sender<SyncEvent>,
    pub(super) network_event_receiver: broadcast::Receiver<NetworkEvent>,
    pub(super) network: Arc<dyn NetworkManager>,
    pub(super) shutdown: CancellationToken,
    pub(super) progress_sender: watch::Sender<SyncManagerProgress>,
}

impl SyncManagerTaskContext {
    pub(super) fn emit_sync_event(&self, event: SyncEvent) {
        let _ = self.sync_event_sender.send(event);
    }
    pub(super) fn emit_sync_events(&self, events: impl IntoIterator<Item = SyncEvent>) {
        for event in events {
            self.emit_sync_event(event);
        }
    }

    /// Emits [`SyncEvent::StorageCorrupted`] when `error` is a storage corruption, and returns a
    /// failed read or write. It ends the manager's task, which stops the client and reports the
    /// error.
    fn handle_storage_error(&self, error: SyncError) -> SyncResult<()> {
        match error {
            SyncError::Storage(StorageError::Corruption(error)) => {
                self.emit_sync_event(SyncEvent::StorageCorrupted {
                    error,
                });
                Ok(())
            }
            SyncError::Storage(StorageError::Io(_) | StorageError::WriteFailed(_)) => Err(error),
            _ => Ok(()),
        }
    }
}

impl std::fmt::Display for NetworkEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkEvent::PeersUpdated {
                addresses,
                ..
            } => write!(f, "PeersUpdated({} peers)", addresses.len()),
            NetworkEvent::PeerConnected(addr) => write!(f, "PeerConnected({addr})"),
            NetworkEvent::PeerDisconnected(addr) => write!(f, "PeerDisconnected({addr})"),
        }
    }
}

/// The default [`SyncManager::handle_network_event`] body, so an override can delegate to it.
pub(super) async fn default_handle_network_event<M: SyncManager + ?Sized>(
    manager: &mut M,
    event: &NetworkEvent,
    network: &Arc<dyn NetworkManager>,
) -> SyncResult<Vec<SyncEvent>> {
    // `PeersUpdated` kicks off the initial requests: the network manager connects in
    // `start`, after every manager has subscribed, so it is the first thing we hear.
    if let NetworkEvent::PeersUpdated {
        addresses,
        ..
    } = event
    {
        if addresses.is_empty() {
            tracing::info!("{} - no peers available, stopping sync", manager.identifier());
            manager.stop_sync();
            return Ok(vec![]);
        }
        manager.update_target_height(network.tip());
        if manager.state() == SyncState::WaitingForConnections {
            tracing::info!("{} - peers available, starting sync", manager.identifier());
            return manager.start_sync(network).await;
        }
    }
    Ok(vec![])
}

/// Guard that verifies a manager has not already been started.
pub(super) fn ensure_not_started(
    state: SyncState,
    identifier: ManagerIdentifier,
) -> SyncResult<()> {
    if state != SyncState::WaitingForConnections {
        tracing::warn!("{} sync already started.", identifier);
        return Err(SyncError::SyncInProgress(identifier));
    }
    Ok(())
}

#[async_trait]
pub trait SyncManager: Send + Sync + std::fmt::Debug {
    /// Get the unique identifier for this manager.
    fn identifier(&self) -> ManagerIdentifier;

    /// Get the manager's sync state.
    fn state(&self) -> SyncState;

    /// Update the manager's sync state.
    fn set_state(&mut self, state: SyncState);

    /// Update the target height for this manager.
    fn update_target_height(&mut self, _height: u32) {}

    /// Message types this manager subscribes to for topic-based routing.
    ///
    /// The network manager uses this to route only relevant messages to each
    /// manager's task via topic-based filtering.
    fn wanted_message_types(&self) -> &'static [MessageType];

    /// Start the sync process.
    ///
    /// Called after initialization to trigger the initial sync requests.
    /// For example, BlockHeadersManager sends its first getheaders request here.
    /// The default implementation is for reactive managers that just wait for events.
    async fn start_sync(
        &mut self,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        self.set_state(SyncState::WaitForEvents);
        Ok(vec![SyncEvent::SyncStart {
            identifier: self.identifier(),
        }])
    }

    /// Stop the internal processing.
    /// Called when the network manager loses its peers.
    fn stop_sync(&mut self) {
        self.set_state(SyncState::WaitingForConnections);
        self.on_disconnect();
    }

    /// Drop peer-bound in-flight state on disconnect.
    ///
    /// Each manager keeps as much progress as it can across a disconnect, and
    /// only invalidates state that was tied to the now-dead peer. Anything
    /// derivable from durable storage (block headers, filter headers, the
    /// masternode engine) or from preserved per-batch bookkeeping should
    /// survive so reconnect resumes instead of restarting.
    fn on_disconnect(&mut self);

    /// Handle an incoming network message.
    ///
    /// Returns events to emit to other managers.
    async fn handle_message(
        &mut self,
        peer: SocketAddr,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>>;

    /// Handle a sync event from another manager.
    ///
    /// This is how managers learn about progress from other managers.
    /// For example, `FilterHeadersManager` subscribes to `BlockHeadersStored`
    /// events to know when new headers are available.
    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>>;

    /// Periodic tick (every 100ms) for time-based work such as expiry and retry
    /// schedules the broker does not own.
    async fn tick(&mut self, _network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        Ok(vec![])
    }

    /// Handle a network event (peer connection changes).
    ///
    /// Default implementation handles state transitions for WaitingForConnections.
    /// Managers can override to customize behavior.
    async fn handle_network_event(
        &mut self,
        event: &NetworkEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        default_handle_network_event(self, event, network).await
    }

    /// Retrieves the current progress of the Manager.
    fn progress(&self) -> SyncManagerProgress;

    fn try_emit_progress(
        &self,
        progress_before: SyncManagerProgress,
        progress_sender: &watch::Sender<SyncManagerProgress>,
    ) {
        let progress_now = self.progress();
        if progress_now != progress_before {
            let _ = progress_sender.send(progress_now);
        }
    }

    /// Run the manager task, processing messages, events, and periodic ticks.
    ///
    /// This consumes the manager and runs until shutdown is signaled.
    async fn run(mut self, mut context: SyncManagerTaskContext) -> SyncResult<ManagerIdentifier>
    where
        Self: Sized,
    {
        let identifier = self.identifier();
        tracing::info!("{} task starting", identifier);

        let mut sync_event_receiver = context.sync_event_sender.subscribe();

        // Tick interval for periodic housekeeping
        let mut tick_interval = interval(Duration::from_millis(100));

        tracing::info!("{} task entering main loop", identifier);

        loop {
            tokio::select! {
                _ = context.shutdown.cancelled() => {
                    tracing::info!("{} task received shutdown signal", identifier);
                    break;
                }
                // Process incoming network messages
                Some((peer, message)) = context.message_receiver.recv() => {
                    tracing::trace!("{} received message: {}", identifier, message.cmd());
                    // The last subscriber holds the sole reference, so single-subscriber
                    // messages are moved without copying; shared ones (`inv`) are cloned.
                    let message =
                        Arc::try_unwrap(message).unwrap_or_else(|shared| (*shared).clone());
                    let progress_before = self.progress();
                    match self.handle_message(peer, message, &context.network).await {
                        Ok(events) => {
                            if !events.is_empty() {
                                for event in &events {
                                    tracing::debug!("{} emitting: {}", identifier, event);
                                }
                                context.emit_sync_events(events);
                            }
                            self.try_emit_progress(progress_before, &context.progress_sender);
                        }
                        Err(e) => {
                            tracing::error!("{} error handling message: {}", identifier, e);
                            let error_event = SyncEvent::ManagerError {
                                manager: identifier,
                                error: e.to_string(),
                            };
                            context.emit_sync_event(error_event);
                            context.handle_storage_error(e)?;
                        }
                    }
                }
                // Process events from other managers
                result = sync_event_receiver.recv() => {
                    match result {
                        Ok(event) => {
                            tracing::trace!("{} received event: {}", identifier, event);
                            let progress_before = self.progress();
                            match self.handle_sync_event(&event, &context.network).await {
                                Ok(events) => {
                                    if !events.is_empty() {
                                        for e in &events {
                                            tracing::trace!("{} emitting: {}", identifier, e);
                                        }
                                        context.emit_sync_events(events);
                                    }
                                    self.try_emit_progress(progress_before, &context.progress_sender);
                                }
                                Err(e) => {
                                    tracing::error!("{} error handling event: {}", identifier, e);
                                    context.handle_storage_error(e)?;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            // Keep running: a dead manager is a stalled sync. Skipped events
                            // are not recovered, so the bus is sized not to overflow.
                            tracing::warn!("{} lagged sync events, skipped {}", identifier, n);
                        }
                        Err(error) => {
                            tracing::error!("{} sync event error: {}", identifier, error);
                            break;
                        }
                    }
                }
                // Process network events
                result = context.network_event_receiver.recv() => {
                    match result {
                        Ok(event) => {
                            tracing::trace!("{} received network event: {}", identifier, event);
                            let progress_before = self.progress();
                            match self.handle_network_event(&event, &context.network).await {
                                Ok(events) => {
                                    if !events.is_empty() {
                                        for e in &events {
                                            tracing::debug!("{} emitting: {}", identifier, e);
                                        }
                                        context.emit_sync_events(events);
                                    }
                                    self.try_emit_progress(progress_before, &context.progress_sender);
                                }
                                Err(e) => {
                                    tracing::error!("{} error handling network event: {}", identifier, e);
                                    context.handle_storage_error(e)?;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!("{} lagged network events, skipped {}", identifier, n);
                        }
                        Err(error) => {
                            tracing::error!("{} network event error: {}", identifier, error);
                            break;
                        }
                    }
                }
                // Periodic tick for timeouts and housekeeping
                _ = tick_interval.tick() => {
                    let progress_before = self.progress();
                    match self.tick(&context.network).await {
                        Ok(events) => {
                            if !events.is_empty() {
                                context.emit_sync_events(events);
                            }
                            self.try_emit_progress(progress_before, &context.progress_sender);
                        }
                        Err(e) => {
                            tracing::error!("{} tick error: {}", identifier, e);
                            context.handle_storage_error(e)?;
                        }
                    }
                }
            }
        }

        tracing::info!("{} task exiting", identifier);
        Ok(identifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        BlockStorage, PersistentBlockHeaderStorage, PersistentBlockStorage, PersistentStorage,
    };
    use crate::sync::{BlockHeadersProgress, BlocksManager};
    use crate::test_utils::MockNetworkManager;
    use crate::types::HashedBlock;
    use key_wallet_manager::test_utils::{MockWallet, MOCK_WALLET_ID};
    use key_wallet_manager::FilterMatchKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tempfile::TempDir;
    use tokio::sync::{mpsc, RwLock};
    use tokio::time::{sleep, timeout};

    /// Mock manager for testing the task runner.
    struct MockManager {
        identifier: ManagerIdentifier,
        state: SyncState,
        tick_count: Arc<AtomicU32>,
    }

    impl std::fmt::Debug for MockManager {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MockManager").field("identifier", &self.identifier).finish()
        }
    }

    #[async_trait]
    impl SyncManager for MockManager {
        fn identifier(&self) -> ManagerIdentifier {
            self.identifier
        }

        fn state(&self) -> SyncState {
            self.state
        }

        fn set_state(&mut self, state: SyncState) {
            self.state = state;
        }

        fn wanted_message_types(&self) -> &'static [MessageType] {
            &[]
        }

        fn on_disconnect(&mut self) {}

        async fn handle_message(
            &mut self,
            _peer: SocketAddr,
            _msg: InboundMessage,
            _network: &Arc<dyn NetworkManager>,
        ) -> SyncResult<Vec<SyncEvent>> {
            Ok(vec![])
        }

        async fn handle_sync_event(
            &mut self,
            _event: &SyncEvent,
            _network: &Arc<dyn NetworkManager>,
        ) -> SyncResult<Vec<SyncEvent>> {
            Ok(vec![])
        }

        async fn tick(&mut self, _network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
            self.tick_count.fetch_add(1, Ordering::Relaxed);
            Ok(vec![])
        }

        fn progress(&self) -> SyncManagerProgress {
            let mut progress = BlockHeadersProgress::default();
            progress.set_state(self.state);
            SyncManagerProgress::BlockHeaders(progress)
        }
    }

    /// Returns a context for a manager task, and the network event sender that keeps it running.
    fn task_context(
        progress: SyncManagerProgress,
    ) -> (SyncManagerTaskContext, broadcast::Sender<NetworkEvent>) {
        let network_event_sender = broadcast::Sender::new(100);
        let context = SyncManagerTaskContext {
            message_receiver: mpsc::unbounded_channel().1,
            sync_event_sender: broadcast::Sender::new(100),
            network_event_receiver: network_event_sender.subscribe(),
            network: Arc::new(MockNetworkManager::new()),
            shutdown: CancellationToken::new(),
            progress_sender: watch::channel(progress).0,
        };
        (context, network_event_sender)
    }

    /// A needed block whose segment file cannot be read ends the task with the error.
    #[tokio::test]
    async fn a_failed_read_ends_the_manager_task() {
        let temp_dir = TempDir::new().unwrap();
        let headers = PersistentBlockHeaderStorage::open(temp_dir.path()).await.unwrap();
        let mut blocks = PersistentBlockStorage::open(temp_dir.path()).await.unwrap();
        // The cache holds two segments, so the third one evicts the first.
        for height in [200, 1_100, 2_100] {
            blocks.store_block(height, HashedBlock::dummy(height, vec![])).await.unwrap();
        }
        // A folder in place of the file makes every read fail.
        let segment = temp_dir.path().join("blocks/segment_000000.dat");
        fs::remove_file(&segment).unwrap();
        fs::create_dir(&segment).unwrap();

        let manager = BlocksManager::new(
            Arc::new(RwLock::new(MockWallet::new())),
            Arc::new(RwLock::new(headers)),
            Arc::new(RwLock::new(blocks)),
        )
        .await;
        let (context, _network_events) = task_context(manager.progress());
        let sync_events = context.sync_event_sender.clone();
        let task = tokio::spawn(manager.run(context));
        while sync_events.receiver_count() == 0 {
            sleep(Duration::from_millis(10)).await;
        }
        let key = FilterMatchKey::new(200, *HashedBlock::dummy(200, vec![]).hash());
        sync_events
            .send(SyncEvent::BlocksNeeded {
                blocks: BTreeMap::from([(key, BTreeSet::from([MOCK_WALLET_ID]))]),
            })
            .unwrap();

        let result = timeout(Duration::from_secs(20), task).await.expect("the task ends").unwrap();
        assert!(matches!(result, Err(SyncError::Storage(StorageError::Io(_)))), "{result:?}");
    }

    #[tokio::test]
    async fn test_manager_task_shutdown() {
        let tick_count = Arc::new(AtomicU32::new(0));

        let manager = MockManager {
            identifier: ManagerIdentifier::BlockHeader,
            state: SyncState::WaitForEvents,
            tick_count: tick_count.clone(),
        };

        let (context, _network_events) = task_context(manager.progress());
        let shutdown = context.shutdown.clone();

        let handle = tokio::spawn(async move { manager.run(context).await });

        // Let the 100ms tick fire a few times.
        sleep(Duration::from_millis(250)).await;
        shutdown.cancel();

        let result = handle.await.unwrap();
        assert_eq!(result.unwrap(), ManagerIdentifier::BlockHeader);
        assert!(
            tick_count.load(Ordering::Relaxed) >= 2,
            "the run loop should have ticked while alive, got {}",
            tick_count.load(Ordering::Relaxed)
        );
    }
}
