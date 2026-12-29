//! Broadcast acceptance tracking for self-originated transactions.
//!
//! Implements the classic SPV acceptance heuristic: the transaction is sent to
//! a subset of connected peers while being withheld from the rest (the
//! "holdout" set). Peers never re-announce a transaction to the peer they
//! received it from, so an `inv` for our txid from a holdout peer proves the
//! transaction propagated through the network and entered mempools.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dashcore::{Transaction, Txid};

/// How many peers to withhold a broadcast transaction from.
///
/// At least one peer must be withheld for acceptance detection via `inv` echo
/// to work; with a holdout of zero the outcome stays [`BroadcastResult::Uncertain`]
/// until an InstantSend lock or block confirmation arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BroadcastHoldout {
    /// Withhold from half of the connected peers (rounded down).
    #[default]
    Half,
    /// Withhold from a fixed number of peers, clamped so that the
    /// transaction is always sent to at least one peer.
    Count(usize),
}

impl BroadcastHoldout {
    /// Number of peers to withhold from, given `peer_count` connected peers.
    pub fn count_for(&self, peer_count: usize) -> usize {
        match self {
            BroadcastHoldout::Half => peer_count / 2,
            BroadcastHoldout::Count(k) => (*k).min(peer_count.saturating_sub(1)),
        }
    }
}

/// Configuration for broadcast acceptance tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastConfig {
    /// Peers to withhold the initial send from.
    pub holdout: BroadcastHoldout,
    /// Distinct non-recipient peers that must announce the txid back before
    /// the broadcast is considered accepted.
    pub acceptance_threshold: usize,
    /// How long a broadcast may stay pending before its outcome is reported
    /// as uncertain.
    pub acceptance_timeout: Duration,
}

impl Default for BroadcastConfig {
    fn default() -> Self {
        Self {
            holdout: BroadcastHoldout::default(),
            acceptance_threshold: 1,
            acceptance_timeout: Duration::from_secs(60),
        }
    }
}

/// Network-level outcome of a transaction broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastResult {
    /// The transaction propagated through the network: peers we did not send
    /// it to announced it back (or it was InstantSend-locked / mined).
    Accepted {
        /// Number of distinct non-recipient peers that announced the txid.
        /// Zero when acceptance was proven by an InstantSend lock or a block
        /// confirmation before any echo arrived.
        relayed_by: usize,
    },
    /// No acceptance signal arrived within the configured timeout.
    ///
    /// This is also what an invalid transaction looks like: modern Dash Core
    /// removed the BIP61 `reject` message, so there is no negative signal on
    /// the p2p network — a transaction the network refuses simply never
    /// echoes back. The transaction may also still be fine and confirm
    /// later; a late echo, InstantSend lock, or confirmation upgrades the
    /// outcome to `Accepted`.
    Uncertain,
    /// Another transaction took an input of it or of an unconfirmed ancestor, so it is not sent
    /// again and a new dispatch of it ends the same way. A fork can still drop a mined winner
    /// while no ChainLock covers its block, and an `Accepted` can then follow.
    Conflicted {
        /// The mined or InstantSend-locked transaction that won.
        by: Txid,
    },
}

impl std::fmt::Display for BroadcastResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BroadcastResult::Accepted {
                relayed_by,
            } => write!(f, "Accepted(relayed_by={})", relayed_by),
            BroadcastResult::Uncertain => write!(f, "Uncertain"),
            BroadcastResult::Conflicted {
                by,
            } => write!(f, "Conflicted(by={})", by),
        }
    }
}

/// Internal lifecycle state of a tracked broadcast.
///
/// Valid transitions: `Pending -> Accepted | Uncertain`, `Uncertain -> Accepted`
/// and any other state `-> Conflicted`. Every transition emits exactly one
/// `SyncEvent::TransactionBroadcastResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BroadcastStatus {
    /// Broadcast sent, awaiting an acceptance signal.
    Pending,
    /// Accepted by the network (echo threshold, IS lock, or confirmation).
    Accepted,
    /// Timed out without a definitive signal.
    Uncertain,
    /// Beaten by another transaction. Kept so that the transaction is neither sent
    /// nor taken for a peer relay when it is dispatched again.
    Conflicted {
        by: Txid,
    },
}

/// Per-transaction broadcast tracking state.
///
/// The full transaction is stored so rebroadcast works even when the wallet
/// does not consider the transaction relevant (the `transactions` map only
/// holds wallet-relevant entries).
#[derive(Debug, Clone)]
pub(crate) struct TxBroadcastState {
    /// The broadcast transaction.
    pub transaction: Transaction,
    /// Peers the transaction was sent to directly. Announcements from these
    /// peers carry no acceptance information.
    pub sent_to: HashSet<SocketAddr>,
    /// Peers deliberately not sent the transaction; sticky across
    /// rebroadcasts so an echo remains possible.
    pub holdout: HashSet<SocketAddr>,
    /// Non-recipient peers that announced the txid back via `inv`.
    pub announced_by: HashSet<SocketAddr>,
    /// When the broadcast was first initiated (drives the acceptance timeout).
    pub created_at: Instant,
    /// When the transaction was last sent to the network (drives rebroadcast).
    pub last_broadcast: Instant,
    /// Current lifecycle status.
    pub status: BroadcastStatus,
}

impl TxBroadcastState {
    pub fn new(transaction: Transaction, now: Instant) -> Self {
        Self {
            transaction,
            sent_to: HashSet::new(),
            holdout: HashSet::new(),
            announced_by: HashSet::new(),
            created_at: now,
            last_broadcast: now,
            status: BroadcastStatus::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holdout_half_rounds_down() {
        let h = BroadcastHoldout::Half;
        assert_eq!(h.count_for(0), 0);
        assert_eq!(h.count_for(1), 0);
        assert_eq!(h.count_for(2), 1);
        assert_eq!(h.count_for(3), 1);
        assert_eq!(h.count_for(4), 2);
        assert_eq!(h.count_for(5), 2);
    }

    #[test]
    fn holdout_count_clamps_to_leave_one_recipient() {
        let h = BroadcastHoldout::Count(3);
        assert_eq!(h.count_for(0), 0);
        assert_eq!(h.count_for(1), 0);
        assert_eq!(h.count_for(2), 1);
        assert_eq!(h.count_for(4), 3);
        assert_eq!(h.count_for(10), 3);
    }
}
