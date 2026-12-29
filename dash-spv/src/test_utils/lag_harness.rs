//! The real event monitor on a small bus, with its handler held so that a burst overflows it.

use std::fmt::Display;
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::client::event_handler::{spawn_broadcast_monitor, LagResync};
use crate::client::{EventBus, EventHandler, LagSnapshot, PeersSnapshot};
use crate::sync::SyncProgress;

/// The peers every harness snapshot reports.
const PEERS: PeersSnapshot = PeersSnapshot {
    connected: 3,
    best_height: 1000,
};

/// One bus's monitor. It delivers its first event, then waits for [`Self::overflow`]'s burst.
///
/// The wait blocks a worker, so a test needs a runtime with two.
pub struct LagHarness<E> {
    pub tx: broadcast::Sender<E>,
    /// The progress its snapshots carry.
    pub progress: watch::Sender<SyncProgress>,
    pub failure: mpsc::Receiver<String>,
    pub task: JoinHandle<()>,
    pub shutdown: CancellationToken,
    entered: Option<oneshot::Receiver<()>>,
    release: std_mpsc::Sender<()>,
}

/// Spawns `bus`'s monitor on a bus of `capacity` events, delivering to `handler` with `dispatch`.
pub fn lag_harness<E, F>(
    handler: Arc<dyn EventHandler>,
    bus: EventBus,
    capacity: usize,
    dispatch: F,
) -> LagHarness<E>
where
    E: Clone + Display + Send + 'static,
    F: Fn(&dyn EventHandler, &E) + Send + Sync + 'static,
{
    let (tx, rx) = broadcast::channel(capacity);
    let (progress, latest) = watch::channel(SyncProgress::default());
    let (on_failure, failure) = mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let (inside, entered) = oneshot::channel();
    let (release, released) = std_mpsc::channel::<()>();
    let hold = parking_lot::Mutex::new(Some((inside, released)));
    let resync = LagResync {
        progress: Arc::new(Notify::new()),
        latest: Arc::new(move || {
            let progress = latest.borrow().clone();
            Box::pin(async move {
                LagSnapshot {
                    progress,
                    peers: PEERS,
                }
            })
        }),
    };
    let task = spawn_broadcast_monitor(
        bus,
        rx,
        Arc::new(vec![handler]),
        resync,
        shutdown.clone(),
        on_failure,
        move |h, event| {
            dispatch(h, event);
            let held = hold.lock().take();
            if let Some((inside, released)) = held {
                let _ = inside.send(());
                let _ = released.recv();
            }
        },
    );
    LagHarness {
        tx,
        progress,
        failure,
        task,
        shutdown,
        entered: Some(entered),
        release,
    }
}

impl<E: Clone> LagHarness<E> {
    /// Sends `first` and, while its delivery is held, `burst`, then sets the snapshot's
    /// progress to `latest` and lets the monitor go on.
    ///
    /// # Panics
    ///
    /// On a second call: only the first event is held.
    pub async fn overflow(
        &mut self,
        first: E,
        burst: impl IntoIterator<Item = E>,
        latest: SyncProgress,
    ) {
        let entered = self.entered.take().expect("the monitor is held once");
        let _ = self.tx.send(first);
        entered.await.expect("the monitor delivers the first event");
        for event in burst {
            let _ = self.tx.send(event);
        }
        self.progress.send_replace(latest);
        let _ = self.release.send(());
    }
}
