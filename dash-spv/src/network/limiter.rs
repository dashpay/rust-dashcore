//! Sizes the bytes in flight to a peer from what it serves.

use std::time::Duration;

use crate::network::limits::MIN_CAP_BYTES;

/// How often the flow controller re-measures rates and re-sizes the byte caps.
pub(super) const FLOW_TICK: Duration = Duration::from_millis(250);

/// Weight of a new tick in the rate and in-flight averages (~1 s horizon).
const FLOW_EMA_ALPHA: f64 = 0.25;

/// Seconds of a peer's served rate its cap allows in flight. A request sent to the peer
/// waits this long behind the ones before it, so this stays small. It must still exceed
/// the round trip, or a peer limited by its cap cannot show it could serve more.
const TARGET_QUEUE_SECS: f64 = 2.0;

/// Horizon of the served rate. A burst of `n` bytes raises the cap by about `n`.
const SERVED_RATE_SECS: f64 = 2.0;

/// Growth per second of a bound peer's cap, to find more than the served rate shows.
const CAP_PROBE_BYTES_PER_SEC: f64 = 32.0 * 1024.0;

/// Share per second of its excess over the target that a bound peer's cap gives back.
const CAP_DECAY_PER_SEC: f64 = 0.5;

/// Ticks a peer must have served all it can before its rate is compared, and the
/// span its serving rate is averaged over, so a momentary dip never condemns it.
pub(super) const SERVING_SAMPLE_TICKS: u32 = 120;

/// A peer serving below this fraction of the best connected peer's rate is slow.
pub(super) const SLOW_RATE_FRACTION: f64 = 0.25;

/// Unblocked ticks after a wait before the limiter's rate is sampled again: the smallest n
/// with (1 - [`FLOW_EMA_ALPHA`])^n below 5%, so the waited ticks no longer weigh on it.
const REFILL_TICKS: u32 = 11;

/// Sizes a peer's byte cap in seconds of its own served rate: a fast peer reaches
/// megabytes within a second or two and a slow one stays near [`MIN_CAP_BYTES`]. The
/// served rate and the cap only change while the peer is [`ByteLimiter::serving_all`], and
/// the cap rises at once when the served rate supports it. Otherwise a peer shows how much
/// it was asked for, or in a burst how fast the link is, and neither is what it sustains.
pub(super) struct ByteLimiter {
    pub(super) cap: f64,
    /// Bytes/s and bytes in flight, averaged over ticks.
    pub(super) rate: f64,
    in_flight: f64,
    /// Bytes/s the peer serves, averaged over [`SERVED_RATE_SECS`] of ticks in which it
    /// served all it could.
    pub(super) served: f64,
    pub(super) last_bytes: u64,
}

impl ByteLimiter {
    pub(super) fn new(last_bytes: u64) -> Self {
        Self {
            cap: MIN_CAP_BYTES as f64,
            rate: 0.0,
            in_flight: 0.0,
            served: 0.0,
            last_bytes,
        }
    }

    #[cfg(feature = "legacy-net")]
    pub(super) fn rtt(&self) -> f64 {
        self.in_flight / self.rate.max(1.0)
    }

    /// Whether the router has given the peer all its cap allows.
    fn bound(&self, in_flight: u64) -> bool {
        in_flight > 0 && in_flight >= self.cap as u64
    }

    /// Whether what the peer delivers is all it can serve: it is bound, or it holds more than
    /// [`TARGET_QUEUE_SECS`] of what it delivers. A cap raised by a burst leaves the peer below
    /// it, so without the second case the cap never comes down while the queue grows.
    /// Less than [`MIN_CAP_BYTES`] in flight, two header replies, never counts as a backlog.
    fn serving_all(&self, in_flight: u64) -> bool {
        self.bound(in_flight)
            || (in_flight >= MIN_CAP_BYTES && in_flight as f64 > self.rate * TARGET_QUEUE_SECS)
    }

    /// One tick with the cumulative bytes received and the bytes in flight now. Returns the
    /// new cap and whether the peer served all it can. A stall of
    /// our own link, or a tick the client itself held the reader in, says nothing about the
    /// peer, so while `held` the cap stays and it never counts as serving all.
    pub(super) fn tick(&mut self, bytes: u64, in_flight: u64, held: bool) -> (u64, bool) {
        let tick_s = FLOW_TICK.as_secs_f64();
        let got = bytes.saturating_sub(self.last_bytes) as f64 / tick_s;
        self.last_bytes = bytes;
        self.rate += FLOW_EMA_ALPHA * (got - self.rate);
        self.in_flight += FLOW_EMA_ALPHA * (in_flight as f64 - self.in_flight);
        if held {
            return (self.cap as u64, false);
        }

        let serving_all = self.serving_all(in_flight);
        if serving_all {
            self.served += tick_s / SERVED_RATE_SECS * (got - self.served);
        }
        let target = self.served * TARGET_QUEUE_SECS;
        if target > self.cap {
            self.cap = target;
        } else if serving_all {
            // Only a bound peer can show it would serve more than its cap allows.
            if self.bound(in_flight) {
                self.cap += CAP_PROBE_BYTES_PER_SEC * tick_s;
            }
            self.cap -= (self.cap - target).max(0.0) * CAP_DECAY_PER_SEC * tick_s;
        }
        self.cap = self.cap.max(MIN_CAP_BYTES as f64);
        (self.cap as u64, serving_all)
    }
}

/// A peer's limiter plus how fast it serves while serving all it can, for eviction.
pub(super) struct PeerFlow {
    pub(super) limiter: ByteLimiter,
    serving_rate: f64,
    pub(super) serving_ticks: u32,
    /// Unblocked ticks since the reader last waited, saturated at [`REFILL_TICKS`].
    unblocked: u32,
}

impl PeerFlow {
    pub(super) fn new(bytes: u64) -> Self {
        Self {
            limiter: ByteLimiter::new(bytes),
            serving_rate: 0.0,
            serving_ticks: 0,
            unblocked: REFILL_TICKS,
        }
    }

    /// One tick with the peer's cumulative bytes received, its bytes in flight now, whether
    /// our link is stalled and whether the peer's reader waited for queue space. Returns its
    /// new cap.
    pub(super) fn tick(
        &mut self,
        bytes: u64,
        in_flight: u64,
        link_stalled: bool,
        blocked: bool,
    ) -> u64 {
        // PLAN-r3 §2.5.6: blocked time is excluded from the measured rate, including the
        // limiter's average over it until it refills (DEC-2237).
        self.unblocked = if blocked {
            0
        } else {
            (self.unblocked + 1).min(REFILL_TICKS)
        };
        let (cap, serving_all) = self.limiter.tick(bytes, in_flight, link_stalled || blocked);
        // A stall of our own link says nothing about the peer and would drag its average
        // for 30 s, so the limiter never counts it as serving all.
        if serving_all && self.unblocked >= REFILL_TICKS {
            self.serving_ticks += 1;
            let alpha = 1.0 / self.serving_ticks.min(SERVING_SAMPLE_TICKS) as f64;
            self.serving_rate += alpha * (self.limiter.rate - self.serving_rate);
        }
        cap
    }

    /// Returns the peer's serving rate in bytes/s, 0 until measured.
    pub(super) fn serving_rate(&self) -> u64 {
        let measured = self.serving_ticks >= SERVING_SAMPLE_TICKS;
        if measured {
            self.serving_rate as u64
        } else {
            0
        }
    }
}

/// Whether our own link looks stalled this tick, given each peer's bytes delivered in it and
/// its bytes in flight: at least two peers owe us bytes and none sent any. One silent peer
/// can be slow or bursty, all of them at once points at our link.
pub(super) fn link_silent(peers: impl IntoIterator<Item = (u64, u64)>) -> bool {
    let mut owing = 0;
    for (delivered, in_flight) in peers {
        if delivered > 0 {
            return false;
        }
        owing += usize::from(in_flight > 0);
    }
    owing >= 2
}
