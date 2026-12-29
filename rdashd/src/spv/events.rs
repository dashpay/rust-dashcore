//! The client's events. No handler blocks: they run inline in the client's monitor tasks, and
//! `on_error` and `on_fail_stop` in its sync loop's task, before it spawns the client's own stop.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use dash_clock::{Clock as _, MockClock};
#[cfg(feature = "test-hooks")]
use dash_spv::SyncEvent;
use dash_spv::client::FailStopCause;
use dash_spv::network::NetworkEvent;
use dash_spv::{
    EventBus, EventHandler, LagSnapshot, ProgressPercentage as _, SpvError, SyncError, SyncProgress,
};
use dashd_node::shutdown::ShutdownState;
use dashd_node::spv_mode::SpvStart;

use super::Shared;
use super::chain::SpvChain;
use super::panic::Fatal;

/// Latest `on_progress` snapshot with the timestamp of the last sync state transition.
#[derive(Clone, Default)]
pub struct ProgressSnapshot {
    pub progress: SyncProgress,
    pub asset_start_time: i64,
    pub synced: bool,
}

/// One connected SPV peer tracked from `NetworkEvent`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpvPeer {
    pub id: i64,
    pub addr: SocketAddr,
    pub conntime: i64,
}

/// Connected peer table rebuilt on `PeersUpdated` so it heals after a `NetworkEvent` lag.
#[derive(Default)]
struct PeerTable {
    next_id: i64,
    peers: Vec<SpvPeer>,
}

impl PeerTable {
    fn alloc_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn connected(&mut self, addr: SocketAddr, now: i64) {
        self.peers.retain(|p| p.addr != addr);
        let id = self.alloc_id();
        self.peers.push(SpvPeer {
            id,
            addr,
            conntime: now,
        });
    }

    fn disconnected(&mut self, addr: SocketAddr) {
        self.peers.retain(|p| p.addr != addr);
    }

    fn updated(&mut self, addresses: &[SocketAddr], now: i64) {
        let mut old: HashMap<SocketAddr, SpvPeer> =
            self.peers.drain(..).map(|p| (p.addr, p)).collect();
        let mut seen = HashSet::with_capacity(addresses.len());
        for &addr in addresses {
            if !seen.insert(addr) {
                continue;
            }
            let entry = match old.remove(&addr) {
                Some(existing) => existing,
                None => SpvPeer {
                    id: self.alloc_id(),
                    addr,
                    conntime: now,
                },
            };
            self.peers.push(entry);
        }
        self.peers.sort_by_key(|p| p.id);
    }
}

/// Non-blocking cache updated by [`RdashdEvents`] and read directly by SPV RPC handlers.
#[derive(Default)]
pub struct SpvCache {
    progress: Mutex<ProgressSnapshot>,
    peers: Mutex<PeerTable>,
}

impl SpvCache {
    pub fn reset_start_time(&self, now: i64) {
        let mut snap = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        snap.asset_start_time = now;
        snap.synced = snap.progress.is_synced();
    }

    pub fn update_progress(&self, progress: &SyncProgress, now: i64) {
        let mut snap = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        let synced = progress.is_synced();
        if synced != snap.synced {
            snap.synced = synced;
            snap.asset_start_time = now;
        }
        snap.progress = progress.clone();
    }

    pub fn progress_snapshot(&self) -> ProgressSnapshot {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn progress(&self) -> SyncProgress {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner).progress.clone()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner).peers.len()
    }

    pub fn peers(&self) -> Vec<SpvPeer> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner).peers.clone()
    }

    pub fn apply_network_event(&self, event: &NetworkEvent, now: i64) {
        let mut table = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        match event {
            NetworkEvent::PeerConnected(addr) => table.connected(*addr, now),
            NetworkEvent::PeerDisconnected(addr) => table.disconnected(*addr),
            NetworkEvent::PeersUpdated {
                addresses,
                ..
            } => table.updated(addresses, now),
            NetworkEvent::SubscriberStalled {
                ..
            }
            | NetworkEvent::PinnedPeerFailing {
                ..
            } => {}
        }
    }
}

pub struct RdashdEvents {
    fatal: Fatal,
    shutdown: Arc<ShutdownState>,
    clock: Arc<MockClock>,
    cache: Arc<SpvCache>,
    /// Of the wallets, which hear of each new tip.
    chain: Arc<SpvChain>,
    shared: Arc<Shared>,
    tip: AtomicU32,
    /// The client runs: until then its errors are init's, which `start` returns.
    started: AtomicBool,
    last_error: Mutex<Option<String>>,
}

impl RdashdEvents {
    pub fn new(
        ctx: &SpvStart<'_>,
        cache: Arc<SpvCache>,
        chain: Arc<SpvChain>,
        shared: Arc<Shared>,
    ) -> RdashdEvents {
        RdashdEvents {
            fatal: Fatal::new(&ctx.abort),
            shutdown: Arc::clone(&ctx.shutdown),
            clock: Arc::clone(&ctx.clock),
            cache,
            chain,
            shared,
            tip: AtomicU32::new(0),
            started: AtomicBool::new(false),
            last_error: Mutex::new(None),
        }
    }

    pub fn started(&self) {
        self.started.store(true, Ordering::SeqCst);
    }

    pub fn stopped(&self, cause: &str) {
        if self.started.load(Ordering::SeqCst) && !self.shutdown.shutdown_requested() {
            self.fatal.stopped(cause);
        }
    }

    fn tell_tip(&self, progress: &SyncProgress) {
        let height = progress.headers().map_or(0, |headers| headers.current_height());
        if self.tip.swap(height, Ordering::Relaxed) != height {
            self.chain.tell(|sink| sink.updated_block_tip());
        }
    }

    /// The text of the client's last fatal error.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl EventHandler for RdashdEvents {
    #[cfg(feature = "test-hooks")]
    fn on_sync_event(&self, _: &SyncEvent) {
        crate::test_hooks::on_spv_sync_event();
    }

    fn on_progress(&self, progress: &SyncProgress) {
        self.cache.update_progress(progress, self.clock.node_now().secs());
        self.tell_tip(progress);
    }

    fn on_network_event(&self, event: &NetworkEvent) {
        self.cache.apply_network_event(event, self.clock.node_now().secs());
    }

    fn on_events_lagged(&self, _bus: EventBus, _missed: u64, latest: &LagSnapshot) {
        self.cache.update_progress(&latest.progress, self.clock.node_now().secs());
        self.tell_tip(&latest.progress);
    }

    fn on_run_error(&self, error: &SpvError) {
        match error {
            SpvError::Sync(SyncError::AnchorLowered {
                ..
            }) => self.shared.reruns.ask(),
            error => self.on_error(&error.to_string()),
        }
    }

    /// The client is stopping itself, or never started, with its fail-stop latch not tripped.
    fn on_error(&self, error: &str) {
        *self.last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_owned());
        self.stopped(error);
    }

    /// The client's loop saw its fail-stop latch trip, and is stopping the client.
    fn on_fail_stop(&self, cause: &FailStopCause) {
        self.stopped(&cause.message);
    }
}

#[cfg(test)]
mod tests {
    use dash_spv::client::FailStopSource;
    use dashd_node::abort::NodeAbort;
    use dashd_node::logging::Logger;
    use dashd_node::ui::Ui;
    use dashd_node::warnings::Warnings;

    use dash_consensus::primitives::BlockHash;

    use super::*;
    use crate::spv::wallet_tests::bare_chain;

    type Lines = Arc<Mutex<Vec<String>>>;

    /// The events of a node whose log has not opened, and what it writes to stderr.
    fn events() -> (RdashdEvents, Lines) {
        let lines = Lines::default();
        let sink = Arc::clone(&lines);
        let stderr = Box::new(move |s: &str| sink.lock().unwrap().push(s.to_owned()));
        let ui = Arc::new(Ui::with_stderr(Arc::new(Logger::new()), stderr));
        let shutdown = Arc::new(ShutdownState::new());
        let abort = NodeAbort::new(ui, Arc::new(Warnings::new()), Arc::clone(&shutdown));
        let events = RdashdEvents {
            fatal: Fatal::alone(Arc::new(abort)),
            shutdown,
            clock: Arc::new(MockClock::new()),
            cache: Arc::new(SpvCache::default()),
            chain: Arc::new(bare_chain(BlockHash::from([0; 32]))),
            shared: Arc::default(),
            tip: AtomicU32::new(0),
            started: AtomicBool::new(false),
            last_error: Mutex::new(None),
        };
        (events, lines)
    }

    fn aborts(lines: &Lines) -> Vec<String> {
        let lines = lines.lock().unwrap();
        lines.iter().filter_map(|l| l.strip_prefix("*** ")).map(|l| l.trim_end().into()).collect()
    }

    /// An error or a fail-stop of the running client aborts the node, once; one before that is
    /// init's, and one in a shutdown is the shutdown's.
    #[test]
    fn an_error_of_the_running_client_aborts_the_node() {
        let cause = FailStopCause::new(FailStopSource::Storage, "disk full");
        let (running, lines) = events();
        running.on_error("early");
        running.on_fail_stop(&cause);
        assert!(aborts(&lines).is_empty() && !running.shutdown.shutdown_requested());
        running.started();
        running.on_error("monitor closed");
        assert_eq!(aborts(&lines), ["SPV client stopped: monitor closed"]);
        assert_eq!(running.shutdown.exit_status(), 1);
        running.on_error("again");
        running.fatal.stopped("the liveness job, which saw no shutdown yet");
        assert_eq!(aborts(&lines).len(), 1);
        assert_eq!(running.last_error().as_deref(), Some("again"));

        let (latched, lines) = events();
        latched.started();
        latched.on_fail_stop(&cause);
        latched.on_error("what followed");
        assert_eq!(aborts(&lines), ["SPV client stopped: disk full"]);
    }

    /// A lowered start of the chain asks for another run, also when it comes before the node has
    /// seen the client start.
    #[test]
    fn a_lowered_anchor_asks_for_another_run() {
        let (events, lines) = events();
        for asked in 1..=2 {
            events.on_run_error(&SpvError::Sync(SyncError::AnchorLowered {
                from_height: 20,
                to_height: 10,
            }));
            assert_eq!(events.shared.reruns.owed(), asked);
            events.started();
        }
        assert!(aborts(&lines).is_empty() && events.last_error().is_none());
        events.on_run_error(&SpvError::Sync(SyncError::InvalidState("lost".to_owned())));
        assert_eq!(aborts(&lines).len(), 1);
        assert_eq!(events.shared.reruns.owed(), 2);
    }

    #[test]
    fn peer_table_assigns_new_ids_on_reconnect_and_heals_on_peers_updated() {
        let a: SocketAddr = "127.0.0.1:19899".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:19900".parse().unwrap();
        let c: SocketAddr = "[::1]:19901".parse().unwrap();
        let cache = SpvCache::default();

        cache.apply_network_event(&NetworkEvent::PeerConnected(a), 100);
        cache.apply_network_event(
            &NetworkEvent::PeersUpdated {
                addresses: vec![a],
                best_height: 10,
            },
            101,
        );
        assert_eq!(
            cache.peers(),
            [SpvPeer {
                id: 0,
                addr: a,
                conntime: 100,
            }]
        );

        // Disconnect and reconnect to the same address gets a new id and conntime.
        cache.apply_network_event(&NetworkEvent::PeerDisconnected(a), 110);
        assert_eq!(cache.peer_count(), 0);
        cache.apply_network_event(&NetworkEvent::PeerConnected(a), 120);
        assert_eq!(
            cache.peers(),
            [SpvPeer {
                id: 1,
                addr: a,
                conntime: 120,
            }]
        );

        // Simulated lag: b connected and a disconnected without individual events; PeersUpdated
        // rebuilds the table, keeping surviving addresses' ids and allocating fresh ids for new.
        cache.apply_network_event(&NetworkEvent::PeerConnected(b), 125);
        cache.apply_network_event(
            &NetworkEvent::PeersUpdated {
                addresses: vec![c, b, c],
                best_height: 20,
            },
            130,
        );
        assert_eq!(
            cache.peers(),
            [
                SpvPeer {
                    id: 2,
                    addr: b,
                    conntime: 125,
                },
                SpvPeer {
                    id: 3,
                    addr: c,
                    conntime: 130,
                },
            ]
        );
    }
}
