//! The bounds and timeouts of dialling, requests and queues.

use std::collections::VecDeque;
use std::time::Duration;

use dashcore::consensus::encode::serialize;
use dashcore::network::message::{NetworkMessage, RawNetworkMessage};

use crate::network::costs::HEADERS2_RESP_BYTES;

/// Bounded concurrent handshakes per probe round.
pub(super) const CONNECT_CHUNK: usize = 16;

/// A peer is "very bad", taken only as a last resort when the set would otherwise be
/// empty, at a handshake ping of this multiple of the best ping seen, and never below
/// [`BAD_LAG_FLOOR_MS`]. Relative, so a slow link (every peer far away) still fills
/// the set instead of probing forever for a peer that does not exist.
pub(super) const BAD_LAG_MULTIPLIER: u32 = 3;
pub(super) const BAD_LAG_FLOOR_MS: u32 = 1000;

/// Shortest time between two slow-peer swaps.
pub(super) const SWAP_COOLDOWN: Duration = Duration::from_secs(60);

/// How long a swapped out peer is no replacement for another slow one. Two slow peers would
/// otherwise take turns in one slot.
pub(super) const SWAP_BACK_AFTER: Duration = Duration::from_secs(10 * 60);

/// How often the supervisor re-checks a set it is not done with.
pub(super) const FILL_TICK: Duration = Duration::from_secs(2);

pub(super) const DIAL_MARGIN: usize = 2;
pub(super) const CONNECT_DEADLINE: Duration = Duration::from_secs(20);

/// A request unanswered this long is stalled. Its peer becomes a culprit, and [`StallJudge`](super::stall::StallJudge)
/// kicks it and re-queues its work unless our own link may be the one stalled. Deliberately
/// aggressive: replacing a peer that stopped answering is faster than waiting for it, and
/// merely slow peers are already throttled by their per-peer cap.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A far peer gets this many handshake pings instead, when that is longer: its round
/// trip alone can eat most of [`REQUEST_TIMEOUT`], leaving no room to queue work there.
const REQUEST_TIMEOUT_LAGS: u32 = 6;

/// The request timeout for a peer with handshake ping `lag_ms`.
pub(super) fn request_timeout(lag_ms: u32) -> Duration {
    REQUEST_TIMEOUT.max(Duration::from_millis(lag_ms as u64) * REQUEST_TIMEOUT_LAGS)
}

pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long misbehaviour bans an address.
pub(super) const MISBEHAVIOUR_BAN: Duration = Duration::from_secs(24 * 60 * 60);
pub(super) const MAX_DIAL_BACKOFF: Duration = Duration::from_secs(60);
pub(super) const DNS_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub(super) const MAX_PROBED: usize = 32;

/// A new peer's in-flight byte cap until the controller has measured it.
pub const INITIAL_CAP_BYTES: u64 = 2 * HEADERS2_RESP_BYTES;

/// Smallest cap of a peer: two header replies, so a new peer has one queued behind the
/// one it is serving.
pub(super) const MIN_CAP_BYTES: u64 = INITIAL_CAP_BYTES;

/// Messages the local pseudo-connection's queue holds (PLAN-r3 §2.10).
pub const LOCAL_QUEUE_LEN: usize = 64;

/// Dash Core's `MAX_SUBVERSION_LENGTH`. Core drops a `version` with a longer user agent.
pub(crate) const MAX_USER_AGENT_LEN: usize = 256;

/// Wraps `user_agent` in `/` delimiters and caps it at `MAX_USER_AGENT_LEN` bytes.
pub(super) fn normalize_user_agent(user_agent: &str) -> String {
    let body = user_agent.strip_prefix('/').unwrap_or(user_agent);
    let body = body.strip_suffix('/').unwrap_or(body);
    let mut end = body.len().min(MAX_USER_AGENT_LEN - 2);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("/{}/", &body[..end])
}

/// Untracked requests waiting for a connection, oldest first, with their encoded sizes.
/// At most 256 messages or 1 MiB are accepted. A failed write puts its message back at the
/// front, which can exceed that by the one message in flight; it doesn't build up, because
/// the next send pops before anything is put back.
#[derive(Default)]
pub(crate) struct Keyless(pub(super) VecDeque<(NetworkMessage, usize)>);

impl Keyless {
    pub(super) fn push(&mut self, msg: NetworkMessage) -> bool {
        let size = serialize(&RawNetworkMessage {
            magic: 0,
            payload: msg.clone(),
        })
        .len();
        let bytes: usize = self.0.iter().map(|(_, size)| size).sum();
        let room = self.0.len() < 256 && bytes + size <= 1 << 20;
        room.then(|| self.0.push_back((msg, size))).is_some()
    }
}
