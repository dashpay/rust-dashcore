//! Core's `mapport.cpp` (P8e): with `-upnp` or `-natpmp`, the `mapport` task asks the home router
//! to forward our listen port, renews the mapping, and removes it when the node stops.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use dash_p2p::local::LocalScore;
use dash_p2p::{NetCore, Service};
use tokio::sync::watch;
use tokio::task::JoinHandle;

mod natpmp;
mod upnp;

/// How often a mapping is renewed.
const REANNOUNCE_PERIOD: Duration = Duration::from_secs(20 * 60);
/// The wait after a failed attempt.
const RETRY_PERIOD: Duration = Duration::from_secs(5 * 60);
/// How long [`MapPort::stop`] waits for a gateway that does not answer.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Told the external address a gateway gives us.
type Learned<'a> = &'a (dyn Fn(Service) + Send + Sync);

/// The protocols `StartMapPort` enables, and what they read from the host.
pub struct MapPortOptions {
    /// `-upnp`, tried first.
    pub upnp: bool,
    /// `-natpmp`.
    pub natpmp: bool,
    /// The UPnP mapping's description: the package name and version.
    pub description: String,
    /// The default IPv4 gateway, read for each attempt; `None` when there is none.
    pub gateway: Arc<dyn Fn() -> Option<Ipv4Addr> + Send + Sync>,
}

/// The running port mapping: Core's `mapport` thread.
pub struct MapPort {
    interrupt: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MapPort {
    /// Core's `StartMapPort`: `None` when no protocol is enabled.
    // Core: mapport.cpp:290-295 StartMapPort, :235-241 StartThreadMapPort
    pub fn start(
        rt: &tokio::runtime::Handle,
        core: Arc<NetCore>,
        opts: MapPortOptions,
    ) -> Option<Self> {
        if !opts.upnp && !opts.natpmp {
            return None;
        }
        let (interrupt, rx) = watch::channel(false);
        let task = rt.spawn(async move {
            tracing::info!("mapport thread start");
            run(&core, &opts, rx).await;
            tracing::info!("mapport thread exit");
        });
        Some(Self {
            interrupt,
            task,
        })
    }

    /// Core's `InterruptMapPort`.
    // Core: mapport.cpp:297-303
    pub fn interrupt(&self) {
        self.interrupt.send_replace(true);
    }

    /// Core's `StopMapPort`: waits until the mapping is removed.
    /// It gives up after 10 seconds.
    // Core: mapport.cpp:305-311
    pub async fn stop(mut self) {
        self.interrupt();
        if tokio::time::timeout(STOP_TIMEOUT, &mut self.task).await.is_err() {
            tracing::info!(
                "The gateway did not answer in time; the port mapping may still be there"
            );
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

// Core: mapport.cpp:202-233 ThreadMapPort
async fn run(core: &NetCore, opts: &MapPortOptions, mut interrupt: watch::Receiver<bool>) {
    let cfg = core.config();
    let add_local = |external| {
        core.add_local(external, LocalScore::Mapped);
    };
    let learned = cfg.discover.then_some(&add_local as Learned<'_>);
    loop {
        if opts.upnp {
            upnp::process(cfg.listen_port, &opts.description, learned, &mut interrupt).await;
        }
        if opts.natpmp && !*interrupt.borrow() {
            let gateway = (opts.gateway)();
            natpmp::process(gateway, cfg.listen_port, learned, &mut interrupt).await;
        }
        if unless_interrupted(&mut interrupt, tokio::time::sleep(RETRY_PERIOD)).await.is_none() {
            return;
        }
    }
}

/// Waits for `fut`, unless the task is interrupted first.
async fn unless_interrupted<T>(
    interrupt: &mut watch::Receiver<bool>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = interrupt.wait_for(|i| *i) => None,
        t = fut => Some(t),
    }
}
