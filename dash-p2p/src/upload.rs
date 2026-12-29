//! Node-wide byte totals and `-maxuploadtarget` cycle accounting (`CConnman::RecordBytesSent`,
//! `OutboundTargetReached`, `GetOutboundTargetBytesLeft`, `GetMaxOutboundTimeLeftInCycle`).
//!
//! Core keeps the byte totals and upload-target cycle under `m_total_bytes_sent_mutex`; here the
//! monotonic totals stay atomic and the cycle state sits under one leaf mutex next to them. When
//! `max_outbound_limit == 0` (the default), every query returns Core's no-limit value without
//! taking the mutex.

use std::sync::atomic::{AtomicU64, Ordering};

use dash_consensus::tx::max_block_size;
use parking_lot::Mutex;

/// Core's `MAX_UPLOAD_TIMEFRAME`: the default timeframe for `-maxuploadtarget` (1 day, in seconds).
// Core: v24.0.2 src/net.cpp:92
pub const MAX_UPLOAD_TIMEFRAME: u64 = 60 * 60 * 24;

const MAX_UPLOAD_TIMEFRAME_SECS: i64 = MAX_UPLOAD_TIMEFRAME as i64;
const BUFFER_WINDOW_SECS: u64 = 10 * 60;

/// Cycle start time and bytes sent in the current 24-hour upload cycle.
// Core: v24.0.2 src/net.h:1808-1810
#[derive(Default)]
struct UploadCycle {
    /// Core's `nMaxOutboundCycleStartTime`, seconds on the node clock (0 before the first send).
    start: i64,
    /// Core's `nMaxOutboundTotalBytesSentInCycle`.
    bytes_sent: u64,
}

impl UploadCycle {
    /// Core's `CConnman::GetMaxOutboundTimeLeftInCycle_`.
    // Core: v24.0.2 src/net.cpp:4684-4697 CConnman::GetMaxOutboundTimeLeftInCycle_
    fn time_left_in_cycle(&self, limit: u64, now: i64) -> u64 {
        if limit == 0 {
            return 0;
        }
        if self.start == 0 {
            return MAX_UPLOAD_TIMEFRAME;
        }
        let cycle_end = self.start.saturating_add(MAX_UPLOAD_TIMEFRAME_SECS);
        if cycle_end < now {
            0
        } else {
            cycle_end.saturating_sub(now) as u64
        }
    }
}

/// Node-wide byte totals (`CConnman::nTotalBytesRecv` and `nTotalBytesSent`) and the
/// `-maxuploadtarget` cycle state, shared with every [`Peer`](crate::Peer) so disconnects never
/// lower them.
// Core: v24.0.2 src/net.cpp:4638-4728
#[derive(Default)]
pub(crate) struct SharedByteTotals {
    pub(crate) recv: AtomicU64,
    pub(crate) sent: AtomicU64,
    max_outbound_limit: u64,
    cycle: Mutex<UploadCycle>,
}

impl SharedByteTotals {
    /// Creates totals with `max_outbound_limit` bytes per 24-hour cycle (0: no limit).
    pub(crate) fn new(max_outbound_limit: u64) -> Self {
        Self {
            recv: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            max_outbound_limit,
            cycle: Mutex::new(UploadCycle::default()),
        }
    }

    /// Core's `CConnman::RecordBytesRecv`.
    // Core: v24.0.7 src/net.cpp:4652-4657 CConnman::RecordBytesRecv
    pub(crate) fn record_bytes_recv(&self, bytes: u64) {
        let total = self.recv.fetch_add(bytes, Ordering::SeqCst) + bytes;
        tracing::trace!(target: "stats", count = bytes, rate = 0.1, "bandwidth.bytesReceived");
        tracing::trace!(target: "stats", gauge = total, rate = 0.01, "bandwidth.totalBytesReceived");
    }

    /// Core's `CConnman::RecordBytesSent`: adds `bytes` to the monotonic total and, when a target
    /// is configured, to the current 24-hour cycle (resetting the cycle once
    /// `start + MAX_UPLOAD_TIMEFRAME < now`).
    // Core: v24.0.2 src/net.cpp:4645-4663 CConnman::RecordBytesSent
    pub(crate) fn record_bytes_sent(&self, bytes: u64, now: i64) {
        let total = self.sent.fetch_add(bytes, Ordering::SeqCst) + bytes;
        tracing::trace!(target: "stats", count = bytes, rate = 0.01, "bandwidth.bytesSent");
        tracing::trace!(target: "stats", gauge = total, rate = 0.01, "bandwidth.totalBytesSent");
        if self.max_outbound_limit == 0 {
            return;
        }
        let mut cycle = self.cycle.lock();
        if cycle.start.saturating_add(MAX_UPLOAD_TIMEFRAME_SECS) < now {
            cycle.start = now;
            cycle.bytes_sent = 0;
        }
        cycle.bytes_sent = cycle.bytes_sent.saturating_add(bytes);
    }

    /// Core's `CConnman::GetMaxOutboundTarget`.
    // Core: v24.0.2 src/net.cpp:4665-4670 CConnman::GetMaxOutboundTarget
    pub(crate) fn max_outbound_target(&self) -> u64 {
        self.max_outbound_limit
    }

    /// Core's `CConnman::GetMaxOutboundTimeLeftInCycle`.
    // Core: v24.0.2 src/net.cpp:4677-4682 CConnman::GetMaxOutboundTimeLeftInCycle
    pub(crate) fn max_outbound_time_left_in_cycle(&self, now: i64) -> u64 {
        if self.max_outbound_limit == 0 {
            return 0;
        }
        self.cycle.lock().time_left_in_cycle(self.max_outbound_limit, now)
    }

    /// Core's `CConnman::OutboundTargetReached`.
    // Core: v24.0.2 src/net.cpp:4699-4718 CConnman::OutboundTargetReached
    pub(crate) fn outbound_target_reached(&self, historical: bool, now: i64) -> bool {
        let limit = self.max_outbound_limit;
        if limit == 0 {
            return false;
        }
        let cycle = self.cycle.lock();
        if historical {
            // Keep a large enough buffer to at least relay each block once.
            let time_left = cycle.time_left_in_cycle(limit, now);
            let buffer =
                (time_left / BUFFER_WINDOW_SECS).saturating_mul(u64::from(max_block_size(true)));
            if buffer >= limit || cycle.bytes_sent >= limit - buffer {
                return true;
            }
        } else if cycle.bytes_sent >= limit {
            return true;
        }
        false
    }

    /// Core's `CConnman::GetOutboundTargetBytesLeft`.
    // Core: v24.0.2 src/net.cpp:4720-4728 CConnman::GetOutboundTargetBytesLeft
    pub(crate) fn outbound_target_bytes_left(&self) -> u64 {
        let limit = self.max_outbound_limit;
        if limit == 0 {
            return 0;
        }
        limit.saturating_sub(self.cycle.lock().bytes_sent)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use dash_consensus::tx::MAX_DIP0001_BLOCK_SIZE;

    use super::*;
    use crate::dial::loop_tests::{Net, T0, regtest};
    use crate::netaddr::{Address, NetAddr, Service};
    use crate::sock::MemSocket;
    use crate::{CommandString, ConnectionType, OutMsg};

    const START: i64 = 1_700_000_000;

    /// Core: v24.0.2 src/net.cpp:4655 — the cycle resets only when `start + 86400 < now`,
    /// not at `start + 86400 == now`.
    #[test]
    fn cycle_resets_only_strictly_after_timeframe() {
        let totals = SharedByteTotals::new(10_000);
        totals.record_bytes_sent(4_000, START);
        assert_eq!(totals.outbound_target_bytes_left(), 6_000);
        assert_eq!(totals.max_outbound_time_left_in_cycle(START), MAX_UPLOAD_TIMEFRAME);

        // Exactly at `start + 86400`: must not reset.
        let boundary = START + 86_400;
        totals.record_bytes_sent(3_000, boundary);
        assert_eq!(totals.outbound_target_bytes_left(), 3_000);
        assert_eq!(totals.max_outbound_time_left_in_cycle(boundary), 0);

        // One second later (`start + 86400 < now`): resets to a new cycle.
        let after = boundary + 1;
        totals.record_bytes_sent(1_000, after);
        assert_eq!(totals.outbound_target_bytes_left(), 9_000);
        assert_eq!(totals.max_outbound_time_left_in_cycle(after), MAX_UPLOAD_TIMEFRAME);
    }

    /// Core: v24.0.2 src/net.cpp:4706-4715 — historical serving reserves
    /// `(time_left / 600) * MaxBlockSize()` bytes for relaying new blocks.
    #[test]
    fn historical_buffer_formula() {
        let max_blk = u64::from(MAX_DIP0001_BLOCK_SIZE);
        assert_eq!(max_blk, 2_000_000);

        // Full 24h left: 144 * 2_000_000 = 288_000_000 bytes reserved.
        let full_buffer = 144 * max_blk;
        let equal = SharedByteTotals::new(full_buffer);
        assert!(equal.outbound_target_reached(true, START), "buffer >= limit reaches historical");
        assert!(!equal.outbound_target_reached(false, START));

        // 300_000_000 target leaves 12_000_000 for historical blocks at cycle start.
        let totals = SharedByteTotals::new(300_000_000);
        totals.record_bytes_sent(11_999_999, START);
        assert!(!totals.outbound_target_reached(true, START));
        assert!(!totals.outbound_target_reached(false, START));

        totals.record_bytes_sent(1, START);
        assert!(totals.outbound_target_reached(true, START));
        assert!(!totals.outbound_target_reached(false, START));

        // 1199 s left: integer division 1199 / 600 = 1 -> buffer = 2_000_000.
        let t_1199 = START + MAX_UPLOAD_TIMEFRAME_SECS - 1_199;
        let t_near_end = SharedByteTotals::new(10_000_000);
        t_near_end.record_bytes_sent(7_999_999, START);
        assert!(!t_near_end.outbound_target_reached(true, t_1199));
        t_near_end.record_bytes_sent(1, START);
        assert!(t_near_end.outbound_target_reached(true, t_1199));
        assert!(!t_near_end.outbound_target_reached(false, t_1199));

        // 599 s left: 599 / 600 = 0 -> buffer = 0, so historical matches non-historical.
        let t_599 = START + MAX_UPLOAD_TIMEFRAME_SECS - 599;
        assert!(!t_near_end.outbound_target_reached(true, t_599));
        t_near_end.record_bytes_sent(1_999_999, START);
        assert!(!t_near_end.outbound_target_reached(true, t_599));
        t_near_end.record_bytes_sent(1, START);
        assert!(t_near_end.outbound_target_reached(true, t_599));
        assert!(t_near_end.outbound_target_reached(false, t_599));
    }

    /// Core: v24.0.2 src/net.cpp:4720-4728 — bytes left saturates at 0.
    #[test]
    fn bytes_left_saturates_at_zero() {
        let totals = SharedByteTotals::new(5_000);
        assert_eq!(totals.outbound_target_bytes_left(), 5_000);
        totals.record_bytes_sent(4_999, START);
        assert_eq!(totals.outbound_target_bytes_left(), 1);
        assert!(!totals.outbound_target_reached(false, START));

        totals.record_bytes_sent(1, START);
        assert_eq!(totals.outbound_target_bytes_left(), 0);
        assert!(totals.outbound_target_reached(false, START));

        totals.record_bytes_sent(10_000, START);
        assert_eq!(totals.outbound_target_bytes_left(), 0);
        assert!(totals.outbound_target_reached(false, START));
    }

    /// Core: v24.0.2 src/net.cpp:4684-4697 — time left is 0 when limit is 0, and
    /// `MAX_UPLOAD_TIMEFRAME` (86400) before the first send when a limit is set.
    #[test]
    fn time_left_without_limit_and_before_first_send() {
        let unlimited = SharedByteTotals::new(0);
        assert_eq!(unlimited.max_outbound_target(), 0);
        assert_eq!(unlimited.max_outbound_time_left_in_cycle(START), 0);
        assert_eq!(unlimited.outbound_target_bytes_left(), 0);
        assert!(!unlimited.outbound_target_reached(false, START));
        assert!(!unlimited.outbound_target_reached(true, START));
        unlimited.record_bytes_sent(1_000_000, START);
        assert_eq!(unlimited.sent.load(Ordering::SeqCst), 1_000_000);
        assert_eq!(unlimited.max_outbound_time_left_in_cycle(START), 0);
        assert_eq!(unlimited.outbound_target_bytes_left(), 0);
        assert!(!unlimited.outbound_target_reached(false, START));
        assert!(!unlimited.outbound_target_reached(true, START));

        let limited = SharedByteTotals::new(1_000_000);
        assert_eq!(limited.max_outbound_target(), 1_000_000);
        assert_eq!(limited.max_outbound_time_left_in_cycle(START), MAX_UPLOAD_TIMEFRAME);
        limited.record_bytes_sent(100, START);
        assert_eq!(
            limited.max_outbound_time_left_in_cycle(START + 100),
            MAX_UPLOAD_TIMEFRAME - 100
        );
        assert_eq!(limited.max_outbound_time_left_in_cycle(START + MAX_UPLOAD_TIMEFRAME_SECS), 0);
        assert_eq!(
            limited.max_outbound_time_left_in_cycle(START + MAX_UPLOAD_TIMEFRAME_SECS + 50),
            0
        );
    }

    /// Sending bytes through `NetCore`'s existing send path updates the upload-target cycle on
    /// the core's mockable clock; default (`max_outbound_limit == 0`) stays inactive.
    #[tokio::test]
    async fn send_path_counts_into_upload_cycle_on_mock_clock() {
        let limit = 1_000;
        let net = Net::new(regtest(), |cfg| cfg.max_outbound_limit = limit);
        assert_eq!(net.core.max_outbound_target(), limit);
        assert_eq!(net.core.max_outbound_timeframe(), MAX_UPLOAD_TIMEFRAME);
        assert_eq!(net.core.max_outbound_time_left_in_cycle(), MAX_UPLOAD_TIMEFRAME);
        assert_eq!(net.core.outbound_target_bytes_left(), limit);
        assert!(!net.core.outbound_target_reached(false));

        let (ours, theirs) = MemSocket::pair();
        let peer = net.attach_with(
            Address {
                service: Service::new(NetAddr::ipv4([10, 0, 0, 1]), 19899),
                ..Address::default()
            },
            ConnectionType::OutboundFullRelay,
            |a| a.sock = Arc::new(ours),
        );

        // One V1 message: 24-byte header + 100-byte payload = 124 bytes.
        net.core.push(&peer, OutMsg::new(CommandString::PING, vec![0u8; 100]));
        tokio::time::timeout(Duration::from_secs(5), async {
            while net.core.net_totals().sent < 124 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("writer sent the frame");
        let _keep = theirs;
        assert_eq!(net.core.net_totals().sent, 124);
        assert_eq!(net.core.outbound_target_bytes_left(), limit - 124);
        assert_eq!(net.core.max_outbound_time_left_in_cycle(), MAX_UPLOAD_TIMEFRAME);

        // Exactly at `T0 + 86400`: cycle does not reset yet.
        net.clock.set_mocktime(T0 + MAX_UPLOAD_TIMEFRAME_SECS);
        net.core.push(&peer, OutMsg::new(CommandString::PING, vec![0u8; 100]));
        tokio::time::timeout(Duration::from_secs(5), async {
            while net.core.net_totals().sent < 248 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("writer sent second frame");
        assert_eq!(net.core.outbound_target_bytes_left(), limit - 248);
        assert_eq!(net.core.max_outbound_time_left_in_cycle(), 0);

        // One second past the timeframe: next send resets the cycle.
        net.clock.set_mocktime(T0 + MAX_UPLOAD_TIMEFRAME_SECS + 1);
        net.core.push(&peer, OutMsg::new(CommandString::PING, vec![0u8; 100]));
        tokio::time::timeout(Duration::from_secs(5), async {
            while net.core.net_totals().sent < 372 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("writer sent third frame");
        assert_eq!(net.core.outbound_target_bytes_left(), limit - 124);
        assert_eq!(net.core.max_outbound_time_left_in_cycle(), MAX_UPLOAD_TIMEFRAME);

        net.core.shutdown().await;
    }
}
