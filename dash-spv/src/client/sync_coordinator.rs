//! Sync coordination and orchestration.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::core::SyncLoop;
use super::event_handler::{
    spawn_broadcast_monitor, spawn_chainlock_wallet_dispatch, spawn_progress_monitor,
    spawn_reservation_sweep,
};
use super::DashSpvClient;
use crate::error::Result;
use crate::network::NetworkManager;
use crate::sync::SyncEvent;
use crate::SpvError;
use key_wallet_manager::WalletInterface;

const SYNC_COORDINATOR_TICK_MS: Duration = Duration::from_millis(100);
/// How often wallets are checked for blocks to scan again and their progress is recorded.
const RESCAN_RECORD_INTERVAL: Duration = Duration::from_secs(10);

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// Start the client and run the sync loop in the background until `stop()` is called.
    ///
    /// Subscribes to all event channels internally and dispatches events to the
    /// event handler provided at construction. Starts the storage, the sync
    /// managers and the network, and returns once the client is running. If the
    /// sync loop fails, it reports the error through `on_error` and stops the client.
    /// Does nothing if the client is already running.
    ///
    /// Starting can take a few seconds, e.g. when peers have to be discovered
    /// through DNS. If blocking the caller that long is a problem, call `run`
    /// from another task or thread.
    pub async fn run(&self) -> Result<()> {
        let mut sync_loop = self.sync_loop.lock().await;
        self.run_locked(&mut sync_loop).await
    }

    /// Start the client while the caller holds the lock on `sync_loop`.
    pub(super) async fn run_locked(&self, sync_loop: &mut Option<SyncLoop>) -> Result<()> {
        // A loop that failed and still waits for its own stop is done: tear it
        // down here, so the client really runs again.
        if let Some(failed) = sync_loop.take_if(|running| running.shutdown.is_cancelled()) {
            self.stop_locked(failed).await;
        }
        if sync_loop.is_some() {
            return Ok(());
        }

        static NEXT_LOOP_ID: AtomicU64 = AtomicU64::new(0);
        let loop_id = NEXT_LOOP_ID.fetch_add(1, Ordering::Relaxed);

        let handlers = self.event_handlers.clone();
        let loop_shutdown = CancellationToken::new();
        let monitor_shutdown = CancellationToken::new();
        let (monitor_failure_tx, mut monitor_failure_rx) = mpsc::channel::<String>(1);

        // Subscribe and spawn monitors before startup so we don't miss early
        // connection events.
        let sync_event_rx = self.subscribe_sync_events().await;
        let mut fork_rx = self.subscribe_sync_events().await;
        let mut filters_rx = self.subscribe_sync_events().await;
        let mut corruption_rx = self.subscribe_sync_events().await;
        let chainlock_dispatch_rx = self.subscribe_sync_events().await;
        let network_event_rx = self.subscribe_network_events().await;
        let progress_rx = self.subscribe_progress().await;
        let wallet_event_rx = self.wallet.read().await.subscribe_events();

        let sync_task = spawn_broadcast_monitor(
            "SyncEvent",
            sync_event_rx,
            handlers.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_sync_event(event),
        );

        let chainlock_dispatch_task = spawn_chainlock_wallet_dispatch(
            chainlock_dispatch_rx,
            self.wallet.clone(),
            loop_shutdown.clone(),
            monitor_failure_tx.clone(),
        );

        let network_task = spawn_broadcast_monitor(
            "NetworkEvent",
            network_event_rx,
            handlers.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_network_event(event),
        );

        let wallet_task = spawn_broadcast_monitor(
            "WalletEvent",
            wallet_event_rx,
            handlers.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_wallet_event(event),
        );

        let progress_task = spawn_progress_monitor(
            progress_rx,
            handlers.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx,
        );

        let monitors = vec![sync_task, network_task, wallet_task, progress_task];

        if let Err(e) = self.start_sync().await {
            loop_shutdown.cancel();
            monitor_shutdown.cancel();
            let _ = chainlock_dispatch_task.await;
            for monitor in monitors {
                let _ = monitor.await;
            }
            for handler in handlers.iter() {
                handler.on_error(&e.to_string());
            }
            return Err(e);
        }

        // Spawn the reservation sweep only after startup succeeds: it mutates
        // wallet state, so a slow or failing startup must not let it reclaim
        // reservations while `run()` is still on its way to returning an error.
        let reservation_sweep_task =
            self.config.read().await.reservation_sweep_ttl_secs.map(|ttl| {
                spawn_reservation_sweep(self.wallet.clone(), ttl, loop_shutdown.clone())
            });

        // Set before the loop starts, so a loop failing right away clears it.
        self.running.store(true, Ordering::Release);
        let client = self.clone();
        let shutdown = loop_shutdown.clone();

        let task = tokio::spawn(async move {
            tracing::info!("Starting continuous sync monitoring...");

            // Run the sync loop
            let mut sync_coordinator_tick_interval =
                tokio::time::interval(SYNC_COORDINATOR_TICK_MS);
            let mut rescan_interval = tokio::time::interval(RESCAN_RECORD_INTERVAL);

            let error: Option<SpvError> = loop {
                let error: Option<SpvError> = tokio::select! {
                    _ = sync_coordinator_tick_interval.tick() => {
                        client.sync_coordinator.lock().await.tick().await.err().map(Into::into)
                    }
                    _ = loop_shutdown.cancelled() => {
                        break None
                    }
                    // The event branches take every event, since a refused one disables the
                    // branch until the next tick.
                    result @ (Ok(_) | Err(RecvError::Lagged(_))) = fork_rx.recv() => {
                        let Ok(SyncEvent::ForkDetected { fork_height }) = result else {
                            continue;
                        };
                        // Recovering stops this task, so it runs in a task of its own,
                        // which only acts on this loop.
                        loop_shutdown.cancel();
                        let recovering = client.clone();

                        client.detached_tasks.lock().await.spawn(async move {
                            if let Err(e) = recovering.handle_fork(fork_height, loop_id).await {
                                tracing::warn!("Error recovering from the fork: {}", e);
                            }
                        });

                        break None
                    }
                    _ = rescan_interval.tick() => {
                        if let Err(e) = client.update_rescans().await {
                            tracing::warn!("Failed to update the filter rescans: {}", e);
                        }
                        None
                    }
                    result @ (Ok(_) | Err(RecvError::Lagged(_))) = filters_rx.recv() => {
                        let Ok(SyncEvent::FilterHeadersRejected { height, header }) = result else {
                            continue;
                        };
                        loop_shutdown.cancel();
                        let recovering = client.clone();

                        let handlers = handlers.clone();

                        client.detached_tasks.lock().await.spawn(async move {
                            if let Err(e) =
                                recovering.handle_wrong_filters(height, header, loop_id).await
                            {
                                tracing::warn!("Error replacing the filter headers: {}", e);
                                for handler in handlers.iter() {
                                    handler.on_error(&e.to_string());
                                }
                            }
                        });

                        break None
                    }
                    result @ (Ok(_) | Err(RecvError::Lagged(_))) = corruption_rx.recv() => {
                        let Ok(SyncEvent::StorageCorrupted { error }) = result else {
                            continue;
                        };
                        loop_shutdown.cancel();
                        let recovering = client.clone();
                        let handlers = handlers.clone();

                        client.detached_tasks.lock().await.spawn(async move {
                            if let Err(e) = recovering.handle_corruption(error, loop_id).await {
                                tracing::warn!("Error recovering from the corruption: {}", e);
                                for handler in handlers.iter() {
                                    handler.on_error(&e.to_string());
                                }
                            }
                        });

                        break None
                    }
                    Some(msg) = monitor_failure_rx.recv() => {
                        break Some(crate::SpvError::ChannelFailure(
                            "event monitor".into(),
                            msg,
                        ))
                    }
                };

                if error.is_some() {
                    break error;
                }
            };

            client.running.store(false, Ordering::Release);
            loop_shutdown.cancel();
            tracing::info!("Stopping sync monitoring");

            let _ = chainlock_dispatch_task.await;
            if let Some(task) = reservation_sweep_task {
                let _ = task.await;
            }

            if let Some(e) = error {
                for handler in handlers.iter() {
                    handler.on_error(&e.to_string());
                }
                // Stopping waits for this task, so it runs in a task of its own.
                let stopping = client.clone();
                client
                    .detached_tasks
                    .lock()
                    .await
                    .spawn(async move { stopping.stop_failed(loop_id).await });
            }
        });

        *sync_loop = Some(SyncLoop {
            id: loop_id,
            task,
            shutdown,
            monitors,
            monitor_shutdown,
        });

        Ok(())
    }
}
