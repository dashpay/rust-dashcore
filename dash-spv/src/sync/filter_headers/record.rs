//! What the filter sync knows about its peers and disputed filters over the restarts of a client.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use dashcore::BlockHash;
use tokio::sync::Mutex;
use tokio::time::Instant;

/// How many strikes a peer has, with less than [`STRIKE_MEMORY`] between two of them.
const MAX_STRIKES: u32 = 3;
const STRIKE_MEMORY: Duration = Duration::from_secs(60 * 60);
/// How long the peers must stay the same before they count as all there are.
const SETTLE_DELAY: Duration = Duration::from_secs(15);

struct Strike {
    count: u32,
    last: Instant,
    /// Whether a block proves the peer wrong.
    is_proven: bool,
}

impl Strike {
    fn is_out(&self) -> bool {
        self.count >= MAX_STRIKES && self.last.elapsed() < STRIKE_MEMORY
    }

    fn is_proven(&self) -> bool {
        self.is_proven && self.is_out()
    }
}

/// The connected peers, and when one last came or went.
#[derive(Default)]
struct Peers {
    known: HashSet<SocketAddr>,
    since: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct FilterRecord {
    /// A configured peer connects again after a ban, and this keeps its filters out.
    strikes: Mutex<HashMap<SocketAddr, Strike>>,
    peers: Mutex<Peers>,
    /// Who sent the batch of stored filter headers that starts at each height.
    senders: Mutex<BTreeMap<u32, SocketAddr>>,
    /// Blocks not scanned yet for which a peer had another filter than their filter header
    /// stands for.
    disputes: Mutex<BTreeMap<u32, BlockHash>>,
    /// Blocks that prove their stored filter header wrong, which is not dropped yet.
    rejected: Mutex<BTreeMap<u32, BlockHash>>,
}

impl FilterRecord {
    /// Counts a strike against `peer`. Returns whether that was the last one it had.
    pub(crate) async fn add(&self, peer: SocketAddr) -> bool {
        let mut strikes = self.strikes.lock().await;
        strikes.retain(|_, strike| strike.last.elapsed() < STRIKE_MEMORY);
        let strike = Strike {
            count: strikes.get(&peer).map_or(1, |strike| strike.count + 1),
            last: Instant::now(),
            is_proven: strikes.get(&peer).is_some_and(|strike| strike.is_proven),
        };
        let is_out = strike.is_out();
        strikes.insert(peer, strike);
        is_out
    }

    pub(super) async fn set_peers(&self, peers: &[SocketAddr]) {
        let known: HashSet<SocketAddr> = peers.iter().copied().collect();
        let mut peers = self.peers.lock().await;
        if peers.known != known {
            *peers = Peers {
                known,
                since: Some(Instant::now()),
            };
        }
    }

    /// Whether `peer` is proven wrong, or had its last strike and another peer has not. While the
    /// peers still come and go, another one can connect.
    pub(crate) async fn is_distrusted(&self, peer: SocketAddr) -> bool {
        let strikes = self.strikes.lock().await;
        let is_out = |peer| strikes.get(peer).is_some_and(Strike::is_out);
        // It would only prove itself wrong again.
        if strikes.get(&peer).is_some_and(Strike::is_proven) {
            return true;
        }
        if !is_out(&peer) {
            return false;
        }
        let peers = self.peers.lock().await;
        let is_settled = peers.since.is_some_and(|since| since.elapsed() >= SETTLE_DELAY);
        !is_settled || !peers.known.iter().all(is_out)
    }

    /// Notes that `peer` sent the filter headers from `start` on, the highest stored ones.
    pub(crate) async fn note_sender(&self, start: u32, peer: SocketAddr) {
        let mut senders = self.senders.lock().await;
        senders.split_off(&start);
        senders.insert(start, peer);
    }

    /// Takes all strikes of a `peer` that is proven wrong. Returns whether it was not before.
    pub(crate) async fn convict(&self, peer: SocketAddr) -> bool {
        let strike = Strike {
            count: MAX_STRIKES,
            last: Instant::now(),
            is_proven: true,
        };
        let before = self.strikes.lock().await.insert(peer, strike);
        !before.is_some_and(|strike| strike.is_proven())
    }

    /// Convicts the peer that sent the filter header at `height`, which is proven wrong. Returns
    /// it, and where its filter headers begin from `lowest` on, since all of them are in doubt. It
    /// is `base`, the lowest stored one, if that is above genesis and this peer sent it.
    pub(crate) async fn convict_sender(
        &self,
        height: u32,
        lowest: u32,
        base: Option<u32>,
    ) -> (Option<SocketAddr>, u32) {
        let senders = self.senders.lock().await.clone();
        let Some((_, &sender)) = senders.range(..=height).next_back() else {
            return (None, height);
        };
        tracing::warn!("{} sent the wrong filter header at {}", sender, height);
        self.convict(sender).await;
        if let Some(base) = base.filter(|&base| base > 0 && senders.get(&base) == Some(&sender)) {
            return (Some(sender), base);
        }
        let ends = senders.keys().skip(1).copied().chain([u32::MAX]);
        let mut batches = senders.iter().zip(ends);
        let first = batches.find(|((_, peer), end)| **peer == sender && *end > lowest);
        let start = first.map_or(height, |((start, _), _)| (*start).max(lowest).min(height));
        (Some(sender), start)
    }

    /// Forgets what it knows about the storage, which was wiped.
    pub(crate) async fn forget_storage(&self) {
        self.senders.lock().await.clear();
        self.disputes.lock().await.clear();
        self.rejected.lock().await.clear();
    }

    /// Notes that the filter header for a block is proven wrong. It is dropped when the client
    /// stops, or if that fails, when it starts next.
    pub(crate) async fn note_rejected(&self, height: u32, block_hash: BlockHash) {
        self.rejected.lock().await.insert(height, block_hash);
    }

    pub(crate) async fn rejected(&self) -> BTreeMap<u32, BlockHash> {
        self.rejected.lock().await.clone()
    }

    pub(crate) async fn forget_rejected(&self) {
        self.rejected.lock().await.clear();
    }

    pub(crate) async fn note_dispute(&self, height: u32, block_hash: BlockHash) {
        self.disputes.lock().await.insert(height, block_hash);
    }

    /// Forgets the disputes `ended` tells by their height.
    pub(crate) async fn forget_disputes(&self, ended: impl Fn(u32) -> bool) {
        self.disputes.lock().await.retain(|height, _| !ended(*height));
    }

    pub(crate) async fn disputes(&self) -> BTreeMap<u32, BlockHash> {
        self.disputes.lock().await.clone()
    }
}

#[cfg(test)]
mod tests {
    use tokio::time;

    use super::*;
    use crate::test_utils::test_socket_address;

    #[tokio::test(start_paused = true)]
    async fn old_strikes_do_not_count() {
        let (peer, other) = (test_socket_address(1), test_socket_address(2));
        let record = FilterRecord::default();
        record.set_peers(&[peer, other]).await;
        assert!(!record.add(peer).await);
        assert!(!record.add(peer).await);
        time::advance(STRIKE_MEMORY).await;
        assert!(!record.add(peer).await);
        assert!(!record.add(peer).await);
        assert!(!record.is_distrusted(peer).await);
        assert!(record.add(peer).await);
        assert!(record.is_distrusted(peer).await);
        assert!(!record.is_distrusted(other).await);

        record.set_peers(&[peer]).await;
        assert!(record.is_distrusted(peer).await, "another one can still connect");
        time::advance(SETTLE_DELAY).await;
        assert!(!record.is_distrusted(peer).await, "no other peer is left");

        assert!(record.convict(peer).await);
        assert!(record.is_distrusted(peer).await, "it is proven wrong");
        assert!(!record.convict(peer).await, "it is already");
        time::advance(STRIKE_MEMORY).await;
        assert!(!record.is_distrusted(peer).await);
        assert!(record.convict(peer).await);
    }

    /// The sender of a wrong filter header is that of its batch, also after a batch was replaced.
    #[tokio::test]
    async fn the_sender_of_a_wrong_filter_header_is_struck_out() {
        let [a, b, c] = [1, 2, 3].map(test_socket_address);
        let record = FilterRecord::default();
        record.note_sender(0, a).await;
        record.note_sender(2_000, b).await;
        record.note_sender(4_000, b).await;
        record.note_sender(2_500, c).await;

        assert_eq!(record.convict_sender(4_100, 0, None).await, (Some(c), 2_500));
        assert!(record.is_distrusted(c).await);
        assert!(!record.is_distrusted(b).await);
        assert_eq!(record.convict_sender(1_999, 700, None).await, (Some(a), 700));
        assert!(record.is_distrusted(a).await);
    }

    /// Everything a peer sent before a wrong filter header is in doubt, but what is scanned.
    #[tokio::test]
    async fn the_filter_headers_of_a_liar_are_in_doubt() {
        let [a, b] = [1, 2].map(test_socket_address);
        let record = FilterRecord::default();
        for (start, peer) in [(0, a), (2_000, b), (4_000, a), (6_000, b), (8_000, a)] {
            record.note_sender(start, peer).await;
        }

        for (lowest, start) in [(0, 0), (1_999, 1_999), (2_000, 4_000), (5_000, 5_000)] {
            assert_eq!(
                record.convict_sender(9_000, lowest, None).await.1,
                start,
                "from {lowest} on"
            );
        }
        assert_eq!(
            record.convict_sender(8_500, 9_000, None).await.1,
            8_500,
            "all is scanned below"
        );
        // Also what is scanned, if the lowest one of all is among them and not that of genesis.
        for (base, start) in [(0, 5_000), (1_999, 5_000), (2_000, 5_000)] {
            assert_eq!(record.convict_sender(9_000, 5_000, Some(base)).await.1, start);
        }
        record.note_sender(1_999, a).await;
        record.note_sender(4_000, b).await;
        record.note_sender(6_000, a).await;
        assert_eq!(record.convict_sender(7_000, 5_000, Some(1_999)).await.1, 1_999);
        assert_eq!(record.convict_sender(4_500, 4_200, Some(1_999)).await.1, 4_200, "not its own");
        record.forget_storage().await;
        assert_eq!(
            record.convict_sender(100, 0, None).await,
            (None, 100),
            "nobody knows the sender"
        );
    }
}
