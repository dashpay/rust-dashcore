//! Sync coordination and orchestration.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch, Notify};
use tokio_util::sync::CancellationToken;

use super::chain_mode::ChainMode;
use super::core::SyncLoop;
use super::event_handler::{
    spawn_broadcast_monitor, spawn_chainlock_wallet_dispatch, spawn_progress_monitor,
    spawn_reservation_sweep, EventBus, LagResync, LagSnapshot, LagSource, PeersSnapshot,
};
use super::DashSpvClient;
use crate::error::{Result, SyncError};
use crate::network::NetworkManager;
use crate::sync::SyncProgress;
use crate::SpvError;
use key_wallet_manager::WalletInterface;

const SYNC_COORDINATOR_TICK_MS: Duration = Duration::from_millis(100);

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// Start the client and run the sync loop in the background until `stop()` is called.
    ///
    /// Subscribes to all event channels internally and dispatches events to the
    /// event handler provided at construction. Starts the storage, the sync
    /// managers and the network, and returns once the client is running. If the
    /// sync loop fails, it reports the error through `on_error` and stops the client.
    /// Does nothing if the client is already running.
    ///
    /// If the client's fail-stop latch trips while it runs, the client reports it through
    /// `on_fail_stop` and stops. From then on `run` returns
    /// [`FailStopped`](SpvError::FailStopped) and starts nothing. The stop is reported once per
    /// client: a run after a reported one reports nothing, and a run after one that no loop
    /// reported, such as a stop that timed out, reports it.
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
        // down here, so the client really runs again. A failed flush latched the
        // store, so it fails the run.
        let tripped = self.fail_stop.cause();
        let failed = sync_loop.take_if(|running| running.shutdown.is_cancelled());
        if let Some(cause) = tripped {
            if let Some(failed) = failed {
                if let Err(e) = self.stop_locked(failed).await {
                    tracing::error!("Stopping the failed client: {e}");
                }
            }
            let e = SpvError::FailStopped(cause);
            self.report_fatal(&e);
            return Err(e);
        }
        if let Some(failed) = failed {
            if let Err(e) = self.stop_locked(failed).await {
                if matches!(e, SpvError::FailStopped(_)) {
                    self.report_fatal(&e);
                }
                return Err(e);
            }
        }
        if sync_loop.is_some() {
            return Ok(());
        }

        static NEXT_LOOP_ID: AtomicU64 = AtomicU64::new(0);
        let loop_id = NEXT_LOOP_ID.fetch_add(1, Ordering::Relaxed);

        let config = self.config.read().await.clone();
        let resync_chain_locks = Self::chain_lock_resync_on(&config);
        let handlers = self.event_handlers.clone();
        // The chain is open before anything follows it: one mode gives the dispatch its view and
        // the managers their chain inputs (DEC-2317).
        let mut chain = match self.open_chain(&config).await {
            Ok(run) => ChainMode::Chain(run),
            Err(e) => {
                self.report_fatal(&e);
                return Err(e);
            }
        };
        let chain_lock_resync = chain.chain_lock_resync(resync_chain_locks);
        let loop_shutdown = CancellationToken::new();
        let monitor_shutdown = CancellationToken::new();
        let (monitor_failure_tx, mut monitor_failure_rx) = mpsc::channel::<String>(1);

        // Subscribe and spawn monitors before startup so we don't miss early
        // connection events.
        let sync_event_rx = self.subscribe_sync_events().await;
        #[cfg(feature = "__fault-hooks")]
        let sync_event_rx =
            crate::fault_hooks::monitor_event_receiver(sync_event_rx, monitor_shutdown.clone());
        let chainlock_dispatch_rx = self.subscribe_sync_events().await;
        let network_event_rx = self.subscribe_network_events().await;
        let progress_rx = self.subscribe_progress().await;
        let wallet_event_rx = self.wallet.read().await.subscribe_events();
        let chainlock_wallet_rx = self.wallet.read().await.subscribe_events();
        let progress_resync = Arc::new(Notify::new());
        let resync = LagResync {
            progress: progress_resync.clone(),
            latest: lag_source(progress_rx.clone(), self.network.clone()),
        };

        let sync_task = spawn_broadcast_monitor(
            EventBus::Sync,
            sync_event_rx,
            handlers.clone(),
            resync.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_sync_event(event),
        );

        let chainlock_dispatch_task = spawn_chainlock_wallet_dispatch(
            chainlock_dispatch_rx,
            chainlock_wallet_rx,
            progress_rx.clone(),
            chain_lock_resync,
            self.wallet.clone(),
            chain.dispatch_view(),
            loop_shutdown.clone(),
            monitor_failure_tx.clone(),
        );

        let network_task = spawn_broadcast_monitor(
            EventBus::Network,
            network_event_rx,
            handlers.clone(),
            resync.clone(),
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_network_event(event),
        );

        let wallet_task = spawn_broadcast_monitor(
            EventBus::Wallet,
            wallet_event_rx,
            handlers.clone(),
            resync,
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
            |h, event| h.on_wallet_event(event),
        );

        let progress_task = spawn_progress_monitor(
            progress_rx,
            handlers.clone(),
            progress_resync,
            monitor_shutdown.clone(),
            monitor_failure_tx.clone(),
        );

        let monitors = vec![sync_task, network_task, wallet_task, progress_task];
        let mut ended = chain.ended();

        if let Err(e) = self.start_sync(&config, &mut chain).await {
            loop_shutdown.cancel();
            monitor_shutdown.cancel();
            let _ = chainlock_dispatch_task.await;
            for monitor in monitors {
                let _ = monitor.await;
            }
            chain.stop_subscribers();
            if let Err(stop) = chain.stop().await {
                tracing::error!("Stopping the header chain: {stop}");
            }
            self.report_fatal(&e);
            return Err(e);
        }

        let events = self.sync_coordinator.lock().await.event_sender();
        let check = Arc::clone(&self.open_check);
        let queries = self.masternodes.clone();
        chain.start(self.wallet.clone(), check, events, monitor_failure_tx, queries);

        // Spawn the reservation sweep only after startup succeeds: it mutates
        // wallet state, so a slow or failing startup must not let it reclaim
        // reservations while `run()` is still on its way to returning an error.
        let reservation_sweep_task = config
            .reservation_sweep_ttl_secs
            .map(|ttl| spawn_reservation_sweep(self.wallet.clone(), ttl, loop_shutdown.clone()));

        // Set before the loop starts, so a loop failing right away clears it.
        self.running.store(true, Ordering::Release);
        let client = self.clone();
        let shutdown = loop_shutdown.clone();

        let task = tokio::spawn(async move {
            tracing::info!("Starting continuous sync monitoring...");

            // Run the sync loop
            let mut sync_coordinator_tick_interval =
                tokio::time::interval(SYNC_COORDINATOR_TICK_MS);

            let error: Option<SpvError> = loop {
                // The tick is last: every other arm ends the loop, and a tick slower than its
                // interval is always ready again.
                let error: Option<SpvError> = tokio::select! {
                    biased;
                    cause = client.fail_stop.fired() => {
                        break Some(SpvError::FailStopped(cause))
                    }
                    _ = loop_shutdown.cancelled() => {
                        break None
                    }
                    Some((from_height, to_height)) = lowered(&mut ended) => {
                        break Some(SyncError::AnchorLowered { from_height, to_height }.into())
                    }
                    Some(msg) = monitor_failure_rx.recv() => {
                        break Some(crate::SpvError::ChannelFailure(
                            "event monitor".into(),
                            msg,
                        ))
                    }
                    _ = sync_coordinator_tick_interval.tick() => {
                        client.sync_coordinator.lock().await.tick().await.err().map(Into::into)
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
                client.report_fatal(&e);
                // Stopping waits for this task, so it runs in a task of its own.
                let stopping = client.clone();
                client.detached_tasks.spawn(async move { stopping.stop_failed(loop_id).await });
            }
        });

        *sync_loop = Some(SyncLoop {
            id: loop_id,
            task,
            shutdown,
            monitors,
            monitor_shutdown,
            chain,
        });

        Ok(())
    }

    /// Tells the handlers why the client failed: `on_run_error` for `err`, or once the fail-stop has
    /// tripped, `on_fail_stop` with its cause, once per client whichever error it surfaced as.
    fn report_fatal(&self, err: &SpvError) {
        match self.fail_stop.cause() {
            None => {
                for handler in self.event_handlers.iter() {
                    handler.on_run_error(err);
                }
            }
            Some(cause) if self.fail_stop.take_report() => {
                for handler in self.event_handlers.iter() {
                    handler.on_fail_stop(&cause);
                }
            }
            Some(_) => {}
        }
    }
}

/// Reads the latest progress and the connected peers, for the handlers of a lagged bus.
fn lag_source<N: NetworkManager>(
    progress: watch::Receiver<SyncProgress>,
    network: Arc<N>,
) -> LagSource {
    Arc::new(move || {
        let (progress, network) = (progress.clone(), network.clone());
        Box::pin(async move {
            let peers = PeersSnapshot {
                connected: network.connected_count().await,
                best_height: network.tip(),
            };
            let progress = progress.borrow().clone();
            LagSnapshot {
                progress,
                peers,
            }
        })
    })
}

/// The heights of the Reanchor that ended the run (Q-1 (c)); pending until then.
async fn lowered(ended: &mut Option<watch::Receiver<Option<(u32, u32)>>>) -> Option<(u32, u32)> {
    match ended {
        Some(ended) => *ended.wait_for(Option::is_some).await.ok()?,
        None => std::future::pending().await,
    }
}
