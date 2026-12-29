use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, Result};
use dash_spv::network::NetworkEvent;
use dash_spv::{EventHandler, FailStopCause, SyncEvent, SyncProgress};
use key_wallet_manager::WalletEvent;
use tokio::sync::Notify;

use crate::dashboard::Dashboard;

pub const MILESTONE_BLOCK_HEADERS: &str = "block_headers_complete";
pub const MILESTONE_FILTER_HEADERS: &str = "filter_headers_complete";
pub const MILESTONE_FILTERS: &str = "filters_complete";
pub const MILESTONE_SYNC: &str = "sync_complete";

#[derive(Debug)]
pub struct RunMetrics {
    total_ms: u64,
    completed: bool,
    block_headers: Option<Milestone>,
    filter_headers: Option<Milestone>,
    filters: Option<Milestone>,
    sync: Option<Milestone>,
    transactions: u32,
    error: Option<String>,
}

/// When a stage first completed, and the tip height its event named.
#[derive(Clone, Copy, Debug)]
struct Milestone {
    ms: u64,
    height: u32,
}

/// What a client without a network saw from its start to the end of its idle window.
#[derive(Debug)]
pub struct IdleWindow {
    connected: usize,
    peer_connected_events: u32,
    wallet_scan_events: u32,
    error: Option<String>,
}

impl IdleWindow {
    /// An error unless no peer connected, no wallet was scanned and the client reported no error.
    pub fn check(&self) -> Result<()> {
        let quiet = self.connected == 0
            && self.peer_connected_events == 0
            && self.wallet_scan_events == 0
            && self.error.is_none();
        quiet.then_some(()).ok_or_else(|| anyhow!("BENCH_NO_NETWORK=1 run was not idle:\n{self}"))
    }
}

impl fmt::Display for IdleWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "idle_connected:             {}", self.connected)?;
        writeln!(f, "idle_peer_connected_events: {}", self.peer_connected_events)?;
        write!(f, "idle_wallet_scan_events:    {}", self.wallet_scan_events)?;
        if let Some(e) = &self.error {
            write!(f, "\nerror:             {e}")?;
        }
        Ok(())
    }
}

impl fmt::Display for RunMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = |o: Option<Milestone>| o.map_or("-".to_string(), |m| m.ms.to_string());
        let height = |o: Option<Milestone>| o.map_or("-".to_string(), |m| m.height.to_string());

        writeln!(f, "=== dash-spv sync ===")?;
        writeln!(
            f,
            "completed:         {}{}",
            self.completed,
            if self.completed {
                ""
            } else {
                " (TIMED OUT)"
            }
        )?;
        writeln!(f, "total_ms:          {}", self.total_ms)?;
        writeln!(f, "block_headers_ms:  {}", ms(self.block_headers))?;
        writeln!(f, "filter_headers_ms: {}", ms(self.filter_headers))?;
        writeln!(f, "filters_ms:        {}", ms(self.filters))?;
        writeln!(f, "block_headers_height:  {}", height(self.block_headers))?;
        writeln!(f, "filter_headers_height: {}", height(self.filter_headers))?;
        writeln!(f, "filters_height:        {}", height(self.filters))?;
        writeln!(f, "sync_height:           {}", height(self.sync))?;
        write!(f, "transactions:      {}", self.transactions)?;
        if let Some(e) = &self.error {
            write!(f, "\nerror:             {e}")?;
        }

        Ok(())
    }
}

pub struct BenchEventHandler {
    start: Instant,
    inner: Mutex<Inner>,
    done: Notify,
    dashboard: Arc<Dashboard>,
}

struct Inner {
    milestones: BTreeMap<&'static str, Milestone>,
    error: Option<String>,
    completed: bool,
    transactions: u32,
    peer_connected_events: u32,
    wallet_scan_events: u32,
    wallet_synced: Option<Milestone>,
}

impl BenchEventHandler {
    pub fn new(dashboard: Arc<Dashboard>) -> Self {
        Self {
            start: Instant::now(),
            inner: Mutex::new(Inner {
                milestones: BTreeMap::new(),
                error: None,
                completed: false,
                transactions: 0,
                peer_connected_events: 0,
                wallet_scan_events: 0,
                wallet_synced: None,
            }),
            done: Notify::new(),
            dashboard,
        }
    }

    fn record(&self, label: &'static str, height: u32) {
        let ms = self.start.elapsed().as_millis() as u64;
        let mut inner = self.inner.lock().unwrap();
        inner.milestones.entry(label).or_insert(Milestone {
            ms,
            height,
        });
    }

    pub fn completed(&self) -> bool {
        self.inner.lock().unwrap().completed
    }

    pub async fn wait_done(&self) {
        let notified = self.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if self.inner.lock().unwrap().completed {
            return;
        }

        notified.await;
    }

    /// What was seen so far, with `connected` peers connected now.
    pub fn idle_window(&self, connected: usize) -> IdleWindow {
        let inner = self.inner.lock().unwrap();
        IdleWindow {
            connected,
            peer_connected_events: inner.peer_connected_events,
            wallet_scan_events: inner.wallet_scan_events,
            error: inner.error.clone(),
        }
    }

    /// Milliseconds from start when the wallet first reached `expected_height`.
    pub fn wallet_synced_ms(&self, expected_height: u32) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .wallet_synced
            .filter(|m| m.height == expected_height)
            .map(|m| m.ms)
    }

    pub fn snapshot(&self) -> RunMetrics {
        let inner = self.inner.lock().unwrap();
        let milestone = |label| inner.milestones.get(label).copied();
        let sync = milestone(MILESTONE_SYNC);

        RunMetrics {
            total_ms: sync.map_or_else(|| self.start.elapsed().as_millis() as u64, |m| m.ms),
            completed: inner.completed,
            block_headers: milestone(MILESTONE_BLOCK_HEADERS),
            filter_headers: milestone(MILESTONE_FILTER_HEADERS),
            filters: milestone(MILESTONE_FILTERS),
            sync,
            transactions: inner.transactions,
            error: inner.error.clone(),
        }
    }
}

impl EventHandler for BenchEventHandler {
    fn on_sync_event(&self, event: &SyncEvent) {
        match event {
            SyncEvent::BlockHeaderSyncComplete {
                tip_height,
                ..
            } => self.record(MILESTONE_BLOCK_HEADERS, *tip_height),
            SyncEvent::FilterHeadersSyncComplete {
                tip_height,
                ..
            } => self.record(MILESTONE_FILTER_HEADERS, *tip_height),
            SyncEvent::FiltersSyncComplete {
                tip_height,
                ..
            } => self.record(MILESTONE_FILTERS, *tip_height),
            SyncEvent::SyncComplete {
                header_tip,
                ..
            } => {
                self.record(MILESTONE_SYNC, *header_tip);
                self.dashboard.finish();
                let mut inner = self.inner.lock().unwrap();
                inner.completed = true;
                drop(inner);
                self.done.notify_waiters();
            }
            _ => {}
        }
    }

    fn on_network_event(&self, event: &NetworkEvent) {
        if matches!(event, NetworkEvent::PeerConnected(_)) {
            self.inner.lock().unwrap().peer_connected_events += 1;
        }
    }

    fn on_wallet_event(&self, event: &WalletEvent) {
        match event {
            WalletEvent::SyncHeightAdvanced {
                height,
                ..
            } => {
                let ms = self.start.elapsed().as_millis() as u64;
                let mut inner = self.inner.lock().unwrap();
                inner.wallet_scan_events += 1;
                if inner.wallet_synced.is_none_or(|m| *height > m.height) {
                    inner.wallet_synced = Some(Milestone {
                        ms,
                        height: *height,
                    });
                }
            }
            WalletEvent::BlockProcessed {
                ..
            } => {
                self.inner.lock().unwrap().wallet_scan_events += 1;
            }
            _ => {}
        }
    }

    /// Every progress change repaints the bars (throttled inside).
    fn on_progress(&self, progress: &SyncProgress) {
        if let Ok(blocks) = progress.blocks() {
            let seen = blocks.transactions();
            let mut inner = self.inner.lock().unwrap();
            // Highest seen rather than last: the final repaint is whichever
            // progress change happened to land last, not necessarily the one
            // carrying the highest count.
            inner.transactions = inner.transactions.max(seen);
        }
        self.dashboard.render(progress);
    }

    fn on_error(&self, error: &str) {
        let mut inner = self.inner.lock().unwrap();
        if inner.error.is_none() {
            inner.error = Some(error.to_string());
        }
    }

    fn on_fail_stop(&self, cause: &FailStopCause) {
        self.on_error(&format!("fail-stop: {cause}"));
    }
}
