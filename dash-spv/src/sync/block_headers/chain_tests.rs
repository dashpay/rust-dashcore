//! The headers manager on the header task (PLAN-r1 §2.2.3, §2.12; PLAN-S6 §2): its batches go
//! in through the ingress, and the task's replies come back to it, against a chain host on its
//! store.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dash_consensus::Header;
use dashcore::network::constants::NetworkExt;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_headers2::{CompressionState, Headers2Message};
use dashcore::Network;
use test_case::test_case;
use tokio::sync::mpsc;

use super::chain_io::{report_header_misbehaviour, ChainIo};
use super::BlockHeadersManager;
use crate::bridge::headers::{block_hash_from_base, header_from_base};
use crate::chain::CheckpointManager;
use crate::client::chain::tests::host::{core_hash, Host};
use crate::client::chain::tests::step::{bridged, mine};
use crate::client::chain::{HeaderMisbehaviour, HeaderSyncState, ReanchorOutcome, INGRESS_CAP};
use crate::network::{
    InboundMessage, Misbehaviour, NetworkEvent, NetworkManager, PeerRef, RequestKey,
};
use crate::storage::{PersistentBlockHeaderStorage, PersistentMetadataStorage, StorageManager};
use crate::sync::{SyncEvent, SyncManager};
use crate::test_utils::{test_socket_address, MockNetworkManager};

type Manager = BlockHeadersManager<PersistentBlockHeaderStorage, PersistentMetadataStorage>;

/// A headers manager on a host's store, handing its batches to the host's task.
struct Run {
    host: Host,
    manager: Manager,
    mock: Arc<MockNetworkManager>,
    net: Arc<dyn NetworkManager>,
    sub: crate::network::Subscription,
}

impl Run {
    /// The manager has started its sync on an Established host: its first `getheaders` asks
    /// from the anchor.
    async fn new() -> Run {
        Self::on(Host::new().await, None).await
    }

    async fn on(host: Host, credits: Option<std::num::NonZeroUsize>) -> Run {
        let mut run = Self::ready(host, credits).await;
        run.manager.start_sync(&run.net).await.unwrap();
        run
    }

    async fn ready(mut host: Host, credits: Option<std::num::NonZeroUsize>) -> Run {
        let (ingress, replies, status) = host.chain_io();
        Self::with_io(host, ChainIo::new(ingress, replies, status), credits).await
    }

    async fn with_io(host: Host, io: ChainIo, credits: Option<std::num::NonZeroUsize>) -> Run {
        let mut manager = BlockHeadersManager::new(
            host.storage.block_headers(),
            host.storage.metadata(),
            CheckpointManager::for_network(Network::Regtest),
        )
        .await
        .unwrap()
        .with_chain(Some(io));
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(3);
        let net: Arc<dyn NetworkManager> = mock.clone();
        let sub = if let Some(requests) = credits {
            let kinds = manager.wanted_message_types();
            let cap = crate::network::SubCap {
                requests,
                ..crate::network::SubCap::for_kind(crate::network::MessageType::Headers)
            };
            manager.pipeline.requests.subscribe(&net, kinds, cap).await
        } else {
            manager.subscription(&net).await.unwrap()
        };
        Run {
            sub,
            host,
            manager,
            mock,
            net,
        }
    }

    async fn finish_tip(&mut self) {
        self.headers(test_socket_address(1), &[]).await;
        self.settle().await;
        self.manager.tick(&self.net).await.unwrap();
    }

    fn io(&mut self) -> &mut ChainIo {
        self.manager.chain.as_mut().expect("the manager hands its batches to the task")
    }

    fn status(&mut self) -> HeaderSyncState {
        self.io().status()
    }

    async fn headers(&mut self, peer: SocketAddr, headers: &[Header]) -> Vec<SyncEvent> {
        self.try_headers(peer, headers).await.unwrap()
    }

    async fn try_headers(
        &mut self,
        peer: SocketAddr,
        headers: &[Header],
    ) -> crate::error::SyncResult<Vec<SyncEvent>> {
        let msg =
            NetworkMessage::Headers(headers.iter().map(|h| header_from_base(h.raw())).collect());
        self.mock.inject(peer, msg).await;
        loop {
            let item = self.sub.recv().await.expect("subscribed");
            let message = matches!(item, crate::network::Inbound::Message { .. });
            let events = self.manager.handle_capped(item, &self.net).await?;
            if message {
                return Ok(events);
            }
        }
    }

    /// Runs the task until it has answered every batch, the manager taking each reply.
    async fn settle(&mut self) {
        let wait = async {
            while !self.io().settled() {
                tokio::task::yield_now().await;
                self.manager.drain_chain(&self.net).await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(60), wait).await.expect("the task answers");
    }

    /// The first locator hash of each segment request sent since the last call.
    async fn asked_from(&self) -> Vec<dashcore::BlockHash> {
        let sent = self.mock.sent_messages().await;
        self.mock.clear_sent().await;
        sent.iter()
            .filter_map(|m| match m {
                NetworkMessage::GetHeaders(g) => Some(g.locator_hashes[0]),
                _ => None,
            })
            .collect()
    }

    /// The `getheaders` sent to one peer, as `(peer, first locator hash)`.
    async fn asked_of(&self) -> Vec<(SocketAddr, dashcore::BlockHash)> {
        let sent = self.mock.sent_to_messages().await;
        sent.iter()
            .filter_map(|(peer, m)| match m {
                NetworkMessage::GetHeaders(g) => Some((*peer, g.locator_hashes[0])),
                _ => None,
            })
            .collect()
    }
}

/// The chain moves to `a[0]` under the manager's first request, which its peer then answers
/// with `a[..3]`: the manager asks next from `a[2]`, while the published tip is `a[0]`.
async fn asking_above_the_published_tip() -> (Run, Vec<Header>) {
    let mut run = Run::new().await;
    let anchor = run.status().tip;
    assert_eq!(run.asked_from().await, [block_hash_from_base(&anchor.hash)]);
    let a = Host::mined(5, 1);
    run.host.send(&a[..1]).await;
    assert_eq!(run.status().tip.hash, a[0].hash());
    run.headers(test_socket_address(1), &a[..3]).await;
    assert_eq!(run.asked_from().await, [core_hash(&a[2])]);
    run.settle().await;
    let s = run.status();
    assert_eq!(s.tip.hash, a[2].hash());
    assert!(!s.caught_up, "the first round, asked at the anchor, was dropped: {s:?}");
    (run, a)
}

/// `Round.asked` (PLAN-S6 §2): the reply to a request declared from `a[2]` while the chain
/// published `a[0]` carries `a[0]`'s state, what the request was built from, not its locator's.
/// When the task takes it, its tip is `a[2]`, so the round is dropped and nothing is caught up.
#[tokio::test]
async fn tip_round_carries_published_asked_not_locator() {
    let (mut run, _) = asking_above_the_published_tip().await;
    run.headers(test_socket_address(1), &[]).await;
    run.settle().await;
    let s = run.status();
    assert!(!s.caught_up, "a round asked under a[0] applied at a[2]: {s:?}");
}

/// A round dropped by the task's `asks_now` leaves the sync unfinished: once the task has
/// answered every batch, the manager asks again from the published tip, once for that state,
/// and that round finishes it.
#[tokio::test]
async fn stale_asked_round_is_dropped() {
    let (mut run, a) = asking_above_the_published_tip().await;
    let tip_height = run.status().tip.height;
    run.headers(test_socket_address(1), &[]).await;
    run.settle().await;

    let events = run.manager.tick(&run.net).await.unwrap();
    assert!(events.is_empty(), "complete on a dropped round: {events:?}");
    assert_eq!(run.asked_from().await, [core_hash(&a[2])], "asked again from the tip");
    run.manager.pipeline.mark_tip_complete();
    assert!(run.manager.pipeline.is_complete());
    assert!(run.manager.tick(&run.net).await.unwrap().is_empty());
    assert!(run.manager.pipeline.is_complete(), "reopened the tip twice for the same state");
    assert!(run.asked_from().await.is_empty(), "asked again twice for one state");
    run.manager.pipeline.reset_tip_segment();

    run.headers(test_socket_address(1), &[]).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    assert!(
        matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { tip_height: h, .. }] if h == tip_height),
        "{events:?}"
    );
    assert!(run.status().caught_up);
}

/// The re-ask of a dropped round waits on a peer that has left the asked tip for `fork`. The
/// peer answers from the fork, and the sync ends with no request left to blame it for.
async fn re_ask_answered_from_a_fork(kept: usize, n: u32) -> (Run, Vec<Header>, Vec<Header>) {
    let (mut run, a) = asking_above_the_published_tip().await;
    let peer = test_socket_address(1);
    run.headers(peer, &[]).await;
    run.settle().await;
    assert!(run.manager.tick(&run.net).await.unwrap().is_empty());
    let fork = replacing(&a, kept, n);
    run.headers(peer, &fork).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    let height = run.status().tip.height;
    assert!(
        matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { tip_height, .. }] if tip_height == height),
        "{events:?}"
    );
    tokio::time::pause();
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert!(expired.culprits.is_empty() && expired.unanswered.is_empty());
    (run, a, fork)
}

#[tokio::test]
async fn a_re_ask_answered_from_a_fork_ends_the_sync_on_it() {
    let (mut run, _, fork) = re_ask_answered_from_a_fork(1, 4).await;
    assert_eq!(run.status().tip.hash, fork[3].hash());
}

#[tokio::test]
async fn a_re_ask_answered_from_a_fork_without_more_work_ends_the_sync_at_the_tip() {
    let (mut run, a, _) = re_ask_answered_from_a_fork(2, 1).await;
    assert_eq!(run.status().tip.hash, a[2].hash());
}

fn no_peers() -> NetworkEvent {
    NetworkEvent::PeersUpdated {
        addresses: vec![],
        best_height: 0,
    }
}

fn one_peer(peer: SocketAddr) -> NetworkEvent {
    NetworkEvent::PeersUpdated {
        addresses: vec![peer],
        best_height: 0,
    }
}

/// `n` headers that replace `base` from its header at `keep`, not sent to the chain.
fn replacing(base: &[Header], keep: usize, n: u32) -> Vec<Header> {
    mine(base[keep - 1].hash(), 1_000_000 + keep as u32 * 601, n, 9)
}

impl Run {
    /// The peer answers the open request with `fork`, and later ones with nothing more: the
    /// sync ends on `fork`'s tip with no request left to blame the peer for.
    async fn follows(&mut self, fork: &[Header]) {
        let peer = test_socket_address(1);
        self.asked_from().await;
        self.headers(peer, fork).await;
        self.settle().await;
        let mut events = self.manager.tick(&self.net).await.unwrap();
        for _ in 0..2 {
            if self.asked_from().await.is_empty() {
                break;
            }
            self.headers(peer, &[]).await;
            self.settle().await;
            events.extend(self.manager.tick(&self.net).await.unwrap());
        }
        let tip = self.status().tip;
        assert_eq!(tip.hash, fork.last().unwrap().hash());
        assert!(
            matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { tip_height, .. }] if tip_height == tip.height),
            "{events:?}"
        );
        tokio::time::pause();
        let expired = self.mock.expire_after(Duration::from_secs(31)).await;
        assert!(expired.culprits.is_empty() && expired.unanswered.is_empty());
    }
}

#[tokio::test]
async fn a_restart_on_a_replaced_tip_follows_the_fork() {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::on(host, None).await;
    run.follows(&replacing(&a, 2, 2)).await;
}

#[test_case(true; "once synced")]
#[test_case(false; "during the sync")]
#[tokio::test]
async fn a_resume_after_losing_every_peer_follows_a_fork(synced: bool) {
    let mut run = Run::new().await;
    let peer = test_socket_address(1);
    let a = Host::mined(3, 1);
    run.headers(peer, &a).await;
    run.settle().await;
    if synced {
        run.finish_tip().await;
        run.finish_tip().await;
        assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    }
    run.mock.set_connected(0);
    run.manager.losses_handled(1);
    run.manager.handle_network_event(&no_peers(), &run.net).await.unwrap();
    run.mock.set_connected(3);
    run.manager.handle_network_event(&one_peer(peer), &run.net).await.unwrap();
    run.follows(&replacing(&a, 2, 2)).await;
}

/// The peer replaces its chain between its first reply and the empty one that ends the round.
#[tokio::test]
async fn a_round_continued_on_a_replaced_tip_follows_the_fork() {
    let mut run = Run::new().await;
    let anchor = run.status().tip.hash;
    let a = Host::mined(3, 1);
    run.headers(test_socket_address(1), &a).await;
    run.settle().await;
    run.follows(&mine(anchor, 1_000_000, 5, 9)).await;
}

/// An `inv` of a hash the chain does not hold is published as observed before the manager
/// returns: a round asked before it cannot catch the chain up.
#[tokio::test]
async fn inv_unknown_hash_is_observed_before_return() {
    let mut run = Run::new().await;
    let before = run.status();
    let unknown = core_hash(&Host::mined(1, 9)[0]);
    let inv = NetworkMessage::Inv(vec![Inventory::Block(unknown)]);
    run.manager
        .handle_message(run.mock.peer(test_socket_address(1)), inv.into(), &run.net)
        .await
        .unwrap();
    let after = run.status();
    assert!(after.observed > before.observed, "{before:?} -> {after:?}");
    assert!(after.behind && !after.caught_up, "{after:?}");
}

/// An unconnecting reply asks its own peer from the chain locator once the earlier
/// segment from that locator has answered.
#[tokio::test]
async fn unconnecting_reply_sends_getheaders_with_locator_to_that_peer() {
    let mut run = Run::new().await;
    let tip = run.status().tip;
    let orphans = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 2, 3);
    let peer = test_socket_address(2);
    run.headers(peer, &orphans).await;
    run.settle().await;
    assert!(run.asked_of().await.is_empty(), "the older segment still waits");
    run.headers(test_socket_address(1), &[]).await;
    assert_eq!(run.asked_of().await, [(peer, block_hash_from_base(&tip.hash))]);
    assert!(run.mock.misbehaved().is_empty());
}

/// A batch from a connection that closes before the task answers it is still taken, and its
/// `getheaders` goes nowhere: not to the closed connection, nor to its address.
#[tokio::test]
async fn a_closed_connections_batch_is_taken_and_never_answered() {
    let mut run = Run::new().await;
    let orphans = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 2, 3);
    let peer = test_socket_address(2);
    run.headers(peer, &orphans).await;
    run.mock.set_connected(1);
    let gone = NetworkEvent::PeerDisconnected(peer);
    run.manager.handle_network_event(&gone, &run.net).await.unwrap();
    run.settle().await;
    assert!(run.asked_of().await.is_empty(), "asked a gone peer");
}

/// How a weight reaches the choke point.
#[derive(Clone, Copy, Debug)]
enum Via {
    /// Called with the weight.
    Choke,
    /// The reply to an unconnecting batch's reask, pinned to its connection on the capped path.
    Reask,
    /// A reply refused at a checkpoint.
    Checkpoint,
}

/// The one misbehaviour choke point (rule 1): only weight 100 bans, on every path to it.
#[test_case(Via::Choke, 100, true; "weight 100")]
#[test_case(Via::Choke, 20, false; "weight 20")]
#[test_case(Via::Choke, 10, false; "weight 10")]
#[test_case(Via::Choke, 0, false; "weight 0")]
#[test_case(Via::Reask, 100, true; "reask reply weight 100")]
#[test_case(Via::Reask, 20, false; "reask reply weight 20")]
#[test_case(Via::Checkpoint, 100, true; "checkpoint weight 100")]
#[test_case(Via::Checkpoint, 20, false; "checkpoint weight 20")]
#[tokio::test]
async fn only_weight_100_bans(via: Via, weight: u32, banned: bool) {
    let (mock, peer) = match via {
        Via::Choke => {
            let mock = Arc::new(MockNetworkManager::new());
            let net: Arc<dyn NetworkManager> = mock.clone();
            let peer = test_socket_address(3);
            let m = HeaderMisbehaviour {
                result: None,
                reason: "test".into(),
                weight,
            };
            report_header_misbehaviour(&net, &mock.peer(peer), m);
            (mock, peer)
        }
        Via::Reask => {
            let mut run = Run::new().await;
            run.finish_tip().await;
            let peer = test_socket_address(2);
            run.unconnecting(peer).await;
            assert!(run.manager.pinned.iter().any(|pin| pin.id.is_some()), "no reask was sent");
            let good = Host::mined(1, 5);
            let reply = match weight {
                100 => vec![bad_pow(&good[0])],
                _ => [&good[..], &mine(dash_primitives::BlockHash::from([3; 32]), 1_000_000, 1, 2)]
                    .concat(),
            };
            run.headers(peer, &reply).await;
            run.settle().await;
            assert!(run.manager.pinned.is_empty(), "the reply left the reask live");
            (run.mock, peer)
        }
        Via::Checkpoint => {
            let (run, sender, verdict) = checkpoint_mismatch(weight == 100).await;
            assert_eq!(verdict.weight, weight);
            (run.mock, sender.addr())
        }
    };
    assert_eq!(mock.misbehaved(), [(peer, Misbehaviour::InvalidHeader)][..usize::from(banned)]);
}

/// S4b m2: the ingress never drops a batch the pipeline has let go, so no batch after a dropped
/// one is blamed: with the task not running, the batches past the ingress's queue wait in
/// order, every one is taken, and nobody is banned.
#[tokio::test]
async fn batch_after_a_dropped_one_blames_nobody_until_the_reask_answers() {
    let mut run = Run::new().await;
    let a = Host::mined(2 * (INGRESS_CAP as u32 + 2), 1);
    let peer = test_socket_address(1);
    let from = run.mock.peer(peer);
    for (k, batch) in a.chunks(2).enumerate() {
        let offered = run.io().offer(from.clone(), bridged(batch), None);
        assert!(offered.is_ok(), "batch {k}: {offered:?}");
    }
    run.settle().await;
    assert_eq!(run.status().tip.hash, a.last().unwrap().hash());
    assert!(run.mock.misbehaved().is_empty());
    assert!(run.asked_of().await.is_empty());
    // The reask on the capped path: its dropped write fails the request, which scores nobody,
    // and the ask goes to the connection again until it answers.
    tokio::time::pause();
    let other = test_socket_address(2);
    run.unconnecting(other).await;
    let id = run.manager.pinned.front().and_then(|pin| pin.id).expect("the reask is sent");
    run.mock.fail_write(id);
    run.take_failure().await;
    assert!(run.mock.misbehaved().is_empty(), "a dropped reask scored its peer");
    tokio::time::advance(Duration::from_secs(1)).await;
    run.manager.tick(&run.net).await.unwrap();
    let again = run.manager.pinned.front().and_then(|pin| pin.id);
    assert!(again.is_some_and(|again| again != id), "the dropped reask was not sent again");
    assert_eq!(run.asked_of().await.last().map(|(addr, _)| *addr), Some(other));
    run.headers(other, &[]).await;
    run.settle().await;
    assert!(run.manager.pinned.is_empty(), "the reask's reply left it live");
    assert!(run.mock.misbehaved().is_empty());
}

/// Once the task has answered every batch, a complete tip segment follows the published tip:
/// after another peer moved the chain to `a[2]`, the sync peer's `a[3]` is the segment's next
/// header, and its next request asks from `a[3]`, not from the tip the segment had.
#[tokio::test]
async fn the_tip_segment_follows_the_published_tip() {
    let mut run = Run::new().await;
    run.asked_from().await;
    let peer = test_socket_address(1);
    run.headers(peer, &[]).await;
    run.settle().await;
    assert!(run.status().caught_up);
    let a = Host::mined(4, 1);
    run.host.send(&a[..3]).await;
    run.manager.tick(&run.net).await.unwrap();

    run.headers(peer, &a[3..]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[3].hash());
    assert!(!run.manager.pipeline.tip_segment_has_pending_request());
    assert!(run.manager.pipeline.reset_tip_segment());
    run.manager.send_pending(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [core_hash(&a[3])]);
}

#[tokio::test]
async fn announced_headers_finish_sync_once() {
    let mut run = Run::new().await;
    let peer = test_socket_address(1);
    let a = Host::mined(1, 1);
    let inv = NetworkMessage::Inv(vec![Inventory::Block(core_hash(&a[0]))]);
    run.manager.handle_message(run.mock.peer(peer), inv.into(), &run.net).await.unwrap();
    let mut events = run.headers(peer, &a).await;
    run.settle().await;
    // The first empty reply was requested before the header was stepped.
    events.extend(run.headers(peer, &[]).await);
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    events.extend(run.headers(peer, &[]).await);
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    events.extend(run.manager.tick(&run.net).await.unwrap());
    assert_eq!(
        events.iter().filter(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })).count(),
        1
    );
}

#[test_case(false, true; "inventory answered")]
#[test_case(true, true; "peer height answered")]
#[test_case(false, false; "inventory silent")]
#[test_case(true, false; "peer height silent")]
#[tokio::test]
async fn post_sync_tip_request_matches_the_chain_locator(height_event: bool, answered: bool) {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let chain = run.host.chain(3, 1).await;
    run.manager.tick(&run.net).await.unwrap();
    run.mock.clear_sent().await;
    let peer = test_socket_address(1);
    run.mock.set_connected(1);
    tokio::time::pause();
    if height_event {
        let best_height = run.status().tip.height + 1;
        let event = NetworkEvent::PeersUpdated {
            addresses: vec![peer],
            best_height,
        };
        run.manager.handle_network_event(&event, &run.net).await.unwrap();
    } else {
        let inv = NetworkMessage::Inv(vec![Inventory::Block(
            dashcore::BlockHash::from_byte_array([19; 32]),
        )]);
        run.manager.handle_message(run.mock.peer(peer), inv.into(), &run.net).await.unwrap();
        tokio::time::advance(
            super::sync_manager::UNSOLICITED_HEADERS_WAIT_TIMEOUT + Duration::from_millis(1),
        )
        .await;
        run.manager.tick(&run.net).await.unwrap();
    }
    let genesis = Network::Devnet.known_genesis_block_hash();
    let sent = run.mock.sent_messages().await;
    assert!(
        matches!(sent.as_slice(), [NetworkMessage::GetHeaders(ask)] if ask.locator_hashes.first() == Some(&core_hash(&chain[2])) && ask.locator_hashes.last() == Some(&genesis)),
        "{sent:?}"
    );
    if answered {
        let fork = mine(crate::bridge::headers::block_hash_to_base(&genesis), 1_000_000, 9, 2);
        run.headers(peer, &fork).await;
        assert!(
            run.manager.pipeline.is_tip_complete(),
            "the fork reply did not settle the catch-up request"
        );
        run.settle().await;
        // Answer any separate reask from processing the fork.
        if !run.asked_of().await.is_empty() {
            run.headers(peer, &[]).await;
        }
    }
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    let expected = if answered {
        Default::default()
    } else {
        [run.mock.peer(peer).id()].into()
    };
    assert_eq!(expired.culprits, expected);
    assert!(expired.unanswered.is_empty());
}

#[tokio::test]
async fn catchup_skips_headers_waiting_for_the_chain() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    run.mock.clear_sent().await;
    let peer = test_socket_address(1);
    let next = Host::mined(2, 1);
    run.manager.handle_headers_pipeline(run.mock.peer(peer), &next, &run.net).await.unwrap();
    assert!(!run.io().settled());
    assert!(run.manager.reopen_for_catchup().await.unwrap());
    run.manager.send_pending(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [core_hash(&next[1])], "already received both headers");
}

#[tokio::test]
async fn catchup_continuation_keeps_the_chain_locator() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let chain = run.host.chain(3, 1).await;
    run.manager.tick(&run.net).await.unwrap();
    let peer = test_socket_address(1);
    run.mock.set_connected(1);
    tokio::time::pause();
    let height = run.status().tip.height;
    let event = NetworkEvent::PeersUpdated {
        addresses: vec![peer],
        best_height: height + 2,
    };
    run.manager.handle_network_event(&event, &run.net).await.unwrap();
    run.mock.clear_sent().await;
    let next = mine(chain[2].hash(), 1_000_000 + 3 * 601, 1, 1);
    run.headers(peer, &next).await;
    let genesis = Network::Devnet.known_genesis_block_hash();
    let sent = run.mock.sent_messages().await;
    assert!(
        matches!(sent.as_slice(), [NetworkMessage::GetHeaders(ask)]
        if ask.locator_hashes.first() == Some(&core_hash(&next[0]))
        && ask.locator_hashes.last() == Some(&genesis)),
        "continuation locator: {sent:?}"
    );
    let fork = mine(crate::bridge::headers::block_hash_to_base(&genesis), 1_000_000, 9, 2);
    run.headers(peer, &fork).await;
    assert!(run.manager.pipeline.is_tip_complete());
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert!(expired.culprits.is_empty() && expired.unanswered.is_empty());
}

#[tokio::test]
async fn locator_read_error_keeps_the_continuation_and_applies_the_reply() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let peer = test_socket_address(1);
    let event = NetworkEvent::PeersUpdated {
        addresses: vec![peer],
        best_height: Host::anchor_height() + 2,
    };
    run.manager.handle_network_event(&event, &run.net).await.unwrap();
    run.mock.clear_sent().await;
    let headers = Host::mined(1, 1);
    let out = crate::test_utils::FAIL_TIP_LOCATOR.scope((), run.try_headers(peer, &headers)).await;
    assert!(out.is_ok(), "the matched reply must finish processing: {out:?}");
    let sent = run.mock.sent_messages().await;
    assert!(matches!(&sent[..], [NetworkMessage::GetHeaders(ask)]
        if ask.locator_hashes.first() == Some(&core_hash(&headers[0]))
        && ask.locator_hashes.last() == Some(&Network::Devnet.known_genesis_block_hash())));
    run.settle().await;
    assert_eq!(run.status().tip.hash, headers[0].hash());
}

#[tokio::test]
async fn an_unanswered_inv_is_reasked_after_sync() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let peer = test_socket_address(1);
    let mut events = run.headers(peer, &[]).await;
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    assert!(events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })));
    let a = Host::mined(1, 1);
    let inv = NetworkMessage::Inv(vec![Inventory::Block(core_hash(&a[0]))]);
    run.manager.handle_message(run.mock.peer(peer), inv.into(), &run.net).await.unwrap();
    run.mock.clear_sent().await;
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "the announcement is still fresh");
    tokio::time::advance(
        super::sync_manager::UNSOLICITED_HEADERS_WAIT_TIMEOUT + Duration::from_millis(1),
    )
    .await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await.len(), 1, "the stale announcement is asked for");
}

/// A block announced once the headers are in leaves the chain behind, and its header comes on its
/// own. The first start waits for a caught-up chain, so the tip is asked again. A chain already
/// Established has nothing waiting, and nothing is asked.
#[test_case(Host::replaceable().await, 1; "a first start")]
#[test_case(Host::new().await, 0; "a later start")]
#[tokio::test]
async fn a_block_announced_after_the_headers_keeps_no_first_start(host: Host, asked: usize) {
    let mut run = Run::on(host, None).await;
    run.finish_tip().await;
    assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    assert_eq!(run.status().established, asked == 0);
    tokio::time::pause();
    let peer = test_socket_address(1);
    let a = Host::mined(1, 1);
    let inv = NetworkMessage::Inv(vec![Inventory::Block(core_hash(&a[0]))]);
    run.manager.handle_message(run.mock.peer(peer), inv.into(), &run.net).await.unwrap();
    run.headers(peer, &a).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[0].hash());
    assert!(run.status().behind);
    run.asked_from().await;
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "the announcement is still fresh");

    tokio::time::advance(
        super::sync_manager::UNSOLICITED_HEADERS_WAIT_TIMEOUT + Duration::from_millis(1),
    )
    .await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, vec![core_hash(&a[0]); asked]);
    if asked == 1 {
        tokio::time::advance(super::manager::REASK_WAIT).await;
        run.manager.tick(&run.net).await.unwrap();
        assert!(run.asked_from().await.is_empty(), "asked over an open request");
        run.headers(peer, &[]).await;
        run.settle().await;
        let s = run.status();
        assert!(s.caught_up && !s.behind, "{s:?}");
    }
    tokio::time::advance(super::manager::REASK_WAIT).await;
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "asked once more");
}

/// A branch another peer sent that replaces the tip after the sync leaves the chain not caught up,
/// and the first start asks from its tip.
#[tokio::test]
async fn a_reorg_after_the_headers_keeps_no_first_start() {
    let mut run = Run::on(Host::replaceable().await, None).await;
    let peer = test_socket_address(1);
    let a = Host::mined(2, 1);
    run.headers(peer, &a).await;
    run.settle().await;
    run.finish_tip().await;
    assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    run.asked_from().await;

    let fork = replacing(&a, 1, 3);
    run.host.send(&fork).await;
    run.settle().await;
    let s = run.status();
    assert_eq!(s.tip.hash, fork[2].hash());
    assert!(!s.caught_up && !s.established, "{s:?}");
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [core_hash(&fork[2])]);
    run.finish_tip().await;
    assert!(run.status().caught_up);
}

fn two_segments(run: &mut Run, checkpoint: &Header) {
    use super::segment_state::SegmentState;
    let tip = run.status().tip;
    let end = core_hash(checkpoint);
    run.manager.pipeline.set_segments_for_test(vec![
        SegmentState::new(
            0,
            tip.height,
            block_hash_from_base(&tip.hash),
            Some(tip.height + 1),
            Some(end),
        ),
        SegmentState::new(1, tip.height + 1, end, None, None),
    ]);
}

/// The tip segment takes the chain's locator once the segments below it are stored.
#[tokio::test]
async fn a_tip_segment_above_a_checkpoint_follows_a_fork() {
    let mut run = Run::new().await;
    let a = Host::mined(3, 1);
    let peer = test_socket_address(1);
    two_segments(&mut run, &a[0]);
    run.manager.send_pending(&run.net).await.unwrap();
    for part in [&a[..1], &a[1..]] {
        run.headers(peer, part).await;
        run.settle().await;
    }
    run.follows(&replacing(&a, 1, 4)).await;
}

#[tokio::test]
async fn empty_tip_reply_waits_for_lower_segment() {
    let mut run = Run::new().await;
    let a = Host::mined(2, 1);
    let peer = test_socket_address(1);
    two_segments(&mut run, &a[0]);
    run.manager.send_pending(&run.net).await.unwrap();
    run.headers(peer, &a[1..]).await;
    // The first empty answers the older, lower segment on this connection.
    run.headers(peer, &[]).await;
    run.headers(peer, &[]).await;
    run.settle().await;
    assert!(!run.status().caught_up, "lower segment still pending");
    run.headers(peer, &a[..1]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[1].hash());
    run.manager.tick(&run.net).await.unwrap();
    run.headers(peer, &[]).await;
    run.settle().await;
    assert!(run.status().caught_up);
}

#[tokio::test]
async fn a_completed_chain_round_owns_the_completion_decision() {
    let mut run = Run::new().await;
    run.headers(test_socket_address(1), &[]).await;
    run.settle().await;
    assert!(run.status().caught_up);
    let tip = block_hash_from_base(&run.status().tip.hash);
    run.manager.pending_announcements.insert(tip, tokio::time::Instant::now());
    let events = run.manager.finalize_sync_if_complete(&run.net).await.unwrap();
    assert!(matches!(events.as_slice(), [SyncEvent::BlockHeaderSyncComplete { .. }]));
}

/// The chain's peer id for a connection (DEC-2407): one per connection, never by address.
fn chain_id(peer: &PeerRef) -> dash_chain::PeerId {
    dash_chain::PeerId(peer.conn().0 as i64)
}

async fn unconnecting_count(run: &mut Run, peer: &PeerRef) -> Option<u32> {
    run.io().ingress.count(chain_id(peer)).await
}

/// `good` with the first nonce whose hash misses its target: a header the task rejects for its
/// proof of work, on `good`'s parent.
fn bad_pow(good: &Header) -> Header {
    let good = header_from_base(good.raw());
    let bad = (0..256)
        .map(|nonce| dashcore::Header {
            nonce,
            ..good
        })
        .find(|header| header.validate_pow(good.target()).is_err())
        .expect("a regtest header above the target");
    crate::bridge::headers::header_to_consensus(&bad)
}

#[tokio::test]
async fn closed_connections_leave_no_unconnecting_count() {
    let mut run = Run::new().await;
    run.mock.set_connected(21);
    let unattached = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 2);
    let peers: Vec<_> = (1..=21).map(|i| run.mock.peer(test_socket_address(i))).collect();
    for peer in &peers {
        run.headers(peer.addr(), &unattached).await;
    }
    run.settle().await;
    for peer in &peers {
        assert_eq!(unconnecting_count(&mut run, peer).await, Some(1));
    }
    run.mock.set_connected(1);
    // The command queue can take fewer than twenty Forget commands in one tick.
    for _ in 0..2 {
        run.manager.tick(&run.net).await.unwrap();
        assert_eq!(unconnecting_count(&mut run, &peers[0]).await, Some(1));
    }
    for peer in &peers[1..] {
        assert_eq!(unconnecting_count(&mut run, peer).await, None);
    }
}

/// Plan §3 (SB14b): a disconnect forgets its connection's unconnecting count, and a reconnect
/// at the same address counts from nothing. Nine unconnecting batches leave the old connection
/// one short of Core's weight-20 batch, and the tenth, on the new connection, is its first.
#[tokio::test]
async fn forgotten_peer_unconnecting_count_restarts() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let addr = test_socket_address(2);
    let old = run.mock.peer(addr);
    for _ in 0..9 {
        run.unconnecting(addr).await;
    }
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(9));
    run.mock.set_connected(1);
    let gone = NetworkEvent::PeerDisconnected(addr);
    run.manager.handle_network_event(&gone, &run.net).await.unwrap();
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &old).await, None, "the count outlived its connection");
    run.mock.set_connected(2);
    let current = run.mock.peer(addr);
    assert_ne!(chain_id(&old), chain_id(&current));
    run.unconnecting(addr).await;
    assert_eq!(unconnecting_count(&mut run, &current).await, Some(1), "scored as the tenth");
    assert!(run.mock.misbehaved().is_empty());
}

#[tokio::test]
async fn an_in_flight_batch_of_a_closed_connection_is_forgotten_after_its_reply() {
    let mut run = Run::new().await;
    let peer = run.mock.peer(test_socket_address(2));
    let headers = mine(dash_primitives::BlockHash::from([9; 32]), 1_000_000, 1, 1);
    run.io().offer(peer.clone(), bridged(&headers), None).unwrap();
    run.mock.set_connected(1);
    run.manager.chain.as_mut().unwrap().reconcile(run.net.as_ref());
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &peer).await, Some(1));
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &peer).await, None);
}

#[tokio::test]
async fn a_stale_peers_updated_never_forgets_a_live_connection() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let peer = test_socket_address(3);
    let from = run.mock.peer(peer);
    let headers = mine(dash_primitives::BlockHash::from([9; 32]), 1_000_000, 1, 1);
    run.headers(peer, &headers).await;
    run.settle().await;
    let snapshot = NetworkEvent::PeersUpdated {
        addresses: vec![test_socket_address(1), test_socket_address(2)],
        best_height: 0,
    };
    run.manager.handle_network_event(&snapshot, &run.net).await.unwrap();
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &from).await, Some(1));
    assert_eq!(run.mock.sent_connections(), [from.conn()]);
}

#[tokio::test]
async fn a_swapped_connection_at_a_live_address_is_forgotten() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let addr = test_socket_address(2);
    let old = run.mock.peer(addr);
    let unattached = mine(dash_primitives::BlockHash::from([9; 32]), 1_000_000, 1, 1);
    run.headers(addr, &unattached).await;
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(1));
    run.mock.set_connected(1);
    run.mock.set_connected(2);
    let current = run.mock.peer(addr);
    assert_ne!(chain_id(&old), chain_id(&current));
    // The connection now at the address is its own peer: its batch is counted and answered
    // under it alone, before and after the old one is forgotten.
    let own = mine(dash_primitives::BlockHash::from([8; 32]), 1_000_000, 1, 1);
    run.headers(addr, &own).await;
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &current).await, Some(1));
    assert_eq!(run.mock.sent_connections(), [old.conn(), current.conn()]);
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &old).await, None);
    assert_eq!(unconnecting_count(&mut run, &current).await, Some(1));
}

#[tokio::test]
async fn a_late_message_after_disconnect_never_reaches_a_reconnect() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let addr = test_socket_address(2);
    let old = run.mock.peer(addr);
    run.mock.set_connected(1);
    run.manager
        .handle_network_event(&NetworkEvent::PeerDisconnected(addr), &run.net)
        .await
        .unwrap();
    run.mock.set_connected(2);
    let current = run.mock.peer(addr);
    assert_ne!(chain_id(&old), chain_id(&current));
    let batch = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 1);
    run.io().offer(old.clone(), bridged(&batch), None).unwrap();
    run.settle().await;
    assert!(run.mock.sent_connections().is_empty());
    assert!(run.asked_of().await.is_empty(), "the closed connection's reply reached its address");
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &current).await, None);
    // The reconnect inherits nothing: its own batch is counted and answered under it alone.
    let own = mine(dash_primitives::BlockHash::from([8; 32]), 1_000_000, 1, 1);
    run.headers(addr, &own).await;
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &current).await, Some(1));
    assert_eq!(run.mock.sent_connections(), [current.conn()]);
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &old).await, None);
    assert_eq!(unconnecting_count(&mut run, &current).await, Some(1));
}

#[tokio::test]
async fn a_captured_verdict_keeps_its_connection() {
    let mock = Arc::new(MockNetworkManager::new());
    let net: Arc<dyn NetworkManager> = mock.clone();
    let addr = test_socket_address(1);
    let old = mock.peer(addr);
    mock.set_connected(0);
    mock.set_connected(1);
    assert_ne!(old.conn(), mock.peer(addr).conn());
    report_header_misbehaviour(
        &net,
        &old,
        HeaderMisbehaviour {
            result: None,
            reason: "fixture".into(),
            weight: 100,
        },
    );
    assert_eq!(mock.reported_connections(), [(old.conn(), Misbehaviour::InvalidHeader)]);
}

#[tokio::test]
async fn a_snapshot_older_than_a_connection_never_forgets_it() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let snapshot = NetworkEvent::PeersUpdated {
        addresses: vec![test_socket_address(1)],
        best_height: 0,
    };
    run.mock.set_connected(4);
    let new = run.mock.peer(test_socket_address(4));
    let unattached = mine(dash_primitives::BlockHash::from([8; 32]), 1_000_000, 1, 1);
    run.headers(new.addr(), &unattached).await;
    run.settle().await;
    run.manager.handle_network_event(&snapshot, &run.net).await.unwrap();
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(unconnecting_count(&mut run, &new).await, Some(1));
    assert_eq!(run.mock.sent_connections(), [new.conn()]);
}

#[tokio::test]
async fn header_peers_are_the_same_whatever_the_select_order() {
    use crate::sync::{ProgressPercentage, SyncManagerProgress, SyncManagerTaskContext};
    use tokio::sync::{broadcast, watch};
    use tokio_util::sync::CancellationToken;

    for message_first in [true, false] {
        let run = Run::new().await;
        let peer = run.mock.peer(test_socket_address(2));
        let mock = run.mock.clone();
        let (progress_sender, mut progress) = watch::channel(run.manager.progress());
        let shutdown = CancellationToken::new();
        let context = SyncManagerTaskContext {
            capped: Some(run.sub),
            message_receiver: tokio::sync::mpsc::unbounded_channel().1,
            network_event_receiver: mock.events(),
            network: run.net,
            sync_event_sender: broadcast::Sender::new(8),
            progress_sender,
            shutdown: shutdown.clone(),
        };
        let handle = tokio::spawn(run.manager.run(context));
        let mut tip_progress = progress.clone();
        let message = async {
            let headers = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 2);
            let msg = NetworkMessage::Headers(
                headers.iter().map(|h| header_from_base(h.raw())).collect(),
            );
            mock.inject(peer.addr(), msg).await;
            // The next header travels through the same FIFO. Its published tip lets this
            // test observe completion even if the preceding locator write is missing.
            let next = Host::mined(1, 9);
            mock.inject(
                test_socket_address(1),
                NetworkMessage::Headers(vec![header_from_base(next[0].raw())]),
            )
            .await;
            let next_height = Host::anchor_height() + 1;
            tip_progress
                .wait_for(|p| {
                    matches!(p, SyncManagerProgress::BlockHeaders(h) if h.tip_height() == next_height)
                })
                .await
                .unwrap();
        };
        // An older connection at the sender's address leaves, and a snapshot without that
        // address follows: neither may touch the sender's connection.
        let snapshot = async {
            mock.emit_event(NetworkEvent::PeerDisconnected(peer.addr())).await;
            mock.emit_event(NetworkEvent::PeersUpdated {
                addresses: vec![test_socket_address(1)],
                best_height: 25_000,
            })
            .await;
            progress.wait_for(|p| matches!(p, SyncManagerProgress::BlockHeaders(h) if h.target_height() == 25_000)).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            if message_first {
                message.await;
                snapshot.await;
            } else {
                snapshot.await;
                message.await;
            }
        })
        .await
        .expect("both event handlers finished");
        shutdown.cancel();
        handle.await.unwrap().unwrap();
        assert_eq!(mock.sent_connections(), [peer.conn()]);
        assert_eq!(
            run.host.count(chain_id(&peer)).await,
            Some(1),
            "message first: {message_first}"
        );
    }
}

/// BL-1091: A's valid reply and B's bad-PoW reply to one segment, handed over as one batch,
/// are scored each against its own sender: B is reported, and A's run, taken under A, ends A's
/// unconnecting count.
#[tokio::test]
async fn each_reply_in_a_segment_batch_is_scored_against_its_own_sender() {
    let mut run = Run::new().await;
    let a = run.mock.peer(test_socket_address(1));
    let b = run.mock.peer(test_socket_address(2));
    let absent = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 1);
    for p in [&a, &b] {
        run.io().offer(p.clone(), bridged(&absent), None).unwrap();
        run.settle().await;
        assert_eq!(unconnecting_count(&mut run, p).await, Some(1));
    }
    let chain = Host::mined(3, 5);
    two_segments(&mut run, &chain[0]);
    run.headers(a.addr(), &chain[1..2]).await;
    run.headers(b.addr(), &[bad_pow(&chain[2])]).await;
    assert_eq!(run.manager.pipeline.total_buffered(), 2);
    run.mock.clear_sent().await;
    let drained = run.try_headers(test_socket_address(3), &chain[..1]).await;
    assert!(drained.is_ok(), "failed to hand the buffered replies to the task: {drained:?}");
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[1].hash());
    assert_eq!(run.mock.reported_connections(), [(b.conn(), Misbehaviour::InvalidHeader)]);
    assert_eq!(unconnecting_count(&mut run, &a).await, None);
    assert!(run.asked_of().await.is_empty());
}

/// BL-1091: A's bad-PoW reply to a segment is A's alone. B's two later replies to the same
/// segment build on it, so the task refuses them, but they failed on A's data: B gets no
/// count and no report, for the reply that continues A's and for the one that continues B's own
/// refused one, and one `getheaders` from the tip for both (DEC-2487).
#[tokio::test]
async fn a_reply_after_another_peers_invalid_run_blames_nobody() {
    let mut run = Run::new().await;
    let a = run.mock.peer(test_socket_address(1));
    let b = run.mock.peer(test_socket_address(2));
    let chain = Host::mined(2, 5);
    let bad = bad_pow(&chain[1]);
    let on_bad = mine(bad.hash(), 2_000_000, 2, 6);
    two_segments(&mut run, &chain[0]);
    run.headers(a.addr(), &[bad]).await;
    run.headers(b.addr(), &on_bad[..1]).await;
    run.headers(b.addr(), &on_bad[1..]).await;
    assert_eq!(run.manager.pipeline.total_buffered(), 3);
    let drained = run.try_headers(test_socket_address(3), &chain[..1]).await;
    assert!(drained.is_ok(), "failed to hand the buffered replies to the task: {drained:?}");
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[0].hash());
    assert_eq!(run.mock.reported_connections(), [(a.conn(), Misbehaviour::InvalidHeader)]);
    assert_eq!(unconnecting_count(&mut run, &b).await, None);
    assert_eq!(run.mock.sent_connections(), [b.conn()]);
    assert_eq!(run.asked_of().await, [(b.addr(), core_hash(&chain[0]))]);
}

/// DEC-2459 (round-1 minor 1): X's bad-PoW run is refused, then E's unmatched batch is accepted
/// and E's empty reply is taken as a round marker, all before D's run on X's last hash. D's run
/// still failed on X's data: D gets no count and no report, and one `getheaders` (DEC-2487).
#[tokio::test]
async fn a_continuation_handed_over_after_other_batches_blames_nobody() {
    let mut run = Run::new().await;
    let [x, e, d] = [1, 2, 3].map(|i| run.mock.peer(test_socket_address(i)));
    let bad = bad_pow(&Host::mined(1, 5)[0]);
    let on_bad = mine(bad.hash(), 2_000_000, 1, 6);
    let accepted = Host::mined(1, 7);
    run.io().offer(x.clone(), bridged(std::slice::from_ref(&bad)), None).unwrap();
    run.io().offer(e.clone(), bridged(&accepted), None).unwrap();
    run.settle().await;
    run.headers(e.addr(), &[]).await;
    run.settle().await;
    run.io().offer(d.clone(), bridged(&on_bad), None).unwrap();
    run.settle().await;
    assert_eq!(run.status().tip.hash, accepted[0].hash());
    assert_eq!(run.mock.reported_connections(), [(x.conn(), Misbehaviour::InvalidHeader)]);
    assert_eq!(unconnecting_count(&mut run, &d).await, None);
    assert_eq!(run.mock.sent_connections(), [d.conn()]);
    assert_eq!(run.asked_of().await, [(d.addr(), core_hash(&accepted[0]))]);
}

/// DEC-2459 (round-1 minor 2): a reply on a stored parent whose header at the checkpoint's
/// height is not the checkpoint draws the weight-100 verdict only when its headers chain. One
/// whose headers don't chain is charged 20, as Core charges it, and draws no ban.
#[test_case(true; "continuous")]
#[test_case(false; "non-continuous")]
#[tokio::test]
async fn a_checkpoint_mismatch_bans_only_a_continuous_reply(continuous: bool) {
    let (run, sender, verdict) = checkpoint_mismatch(continuous).await;
    assert_eq!(
        verdict.weight,
        if continuous {
            100
        } else {
            20
        }
    );
    let banned = [(sender.conn(), Misbehaviour::InvalidHeader)];
    assert_eq!(run.mock.reported_connections(), banned[..usize::from(continuous)]);
}

/// A reply on the stored tip that misses the checkpoint at its second height, its headers
/// chaining or not: the run, its sender, and the verdict for it.
async fn checkpoint_mismatch(continuous: bool) -> (Run, PeerRef, HeaderMisbehaviour) {
    use super::segment_state::SegmentState;
    let mut run = Run::new().await;
    let tip = run.status().tip;
    let checkpoint = Host::mined(2, 1);
    run.manager.pipeline.set_segments_for_test(vec![SegmentState::new(
        0,
        tip.height,
        block_hash_from_base(&tip.hash),
        Some(tip.height + 2),
        Some(core_hash(&checkpoint[1])),
    )]);
    let mut reply = Host::mined(2, 2);
    if !continuous {
        reply[1] = mine(dash_primitives::BlockHash::from([3; 32]), 1_000_000, 1, 2).remove(0);
    }
    let sender = run.mock.peer(test_socket_address(1));
    let refused = SegmentState::new(
        0,
        tip.height,
        block_hash_from_base(&tip.hash),
        Some(tip.height + 2),
        Some(core_hash(&checkpoint[1])),
    )
    .receive_headers(&reply)
    .unwrap_err();
    assert!(run.headers(sender.addr(), &reply).await.is_empty());
    let verdict = super::manager::checkpoint_verdict(&reply, &refused);
    (run, sender, verdict)
}

/// The progress has the block time of the published tip, also after a fork took over.
#[tokio::test]
async fn the_progress_has_the_time_of_the_published_tip() {
    let mut run = Run::new().await;
    let peer = run.mock.peer(test_socket_address(1));
    for chain in [Host::mined(3, 1), Host::mined(4, 2)] {
        run.io().offer(peer.clone(), bridged(&chain), None).unwrap();
        run.settle().await;
        let tip = chain.last().unwrap();
        assert_eq!(run.status().tip.hash, tip.hash());
        assert_eq!(run.manager.progress.tip_time(), header_from_base(tip.raw()).time);
    }
}

/// A failed run whose last header the chain later takes no longer excuses a batch on it: X's
/// unconnecting run is refused, Y sends it with its parent and it is accepted, and Z's bad-PoW
/// header on it is Z's alone.
#[tokio::test]
async fn a_failed_run_the_chain_now_holds_excuses_nobody() {
    let mut run = Run::new().await;
    let [x, y, z] = [1, 2, 3].map(|i| run.mock.peer(test_socket_address(i)));
    let chain = Host::mined(3, 5);
    run.io().offer(x.clone(), bridged(&chain[1..2]), None).unwrap();
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &x).await, Some(1));
    run.io().offer(y.clone(), bridged(&chain[..2]), None).unwrap();
    run.io().offer(z.clone(), bridged(&[bad_pow(&chain[2])]), None).unwrap();
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[1].hash());
    assert_eq!(run.mock.reported_connections(), [(z.conn(), Misbehaviour::InvalidHeader)]);
}

/// BL-1091's continuation rule on the ingress path: B's batches continue A's unconnecting one,
/// and then B's own refused ones. Only A is counted; B is asked once for all three (DEC-2487).
#[tokio::test]
async fn a_continuation_of_another_peers_unconnecting_batch_blames_nobody() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let a = run.mock.peer(test_socket_address(1));
    let b = run.mock.peer(test_socket_address(2));
    let absent = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 4, 1);
    run.io().offer(a.clone(), bridged(&absent[..1]), None).unwrap();
    for header in &absent[1..] {
        run.io().offer(b.clone(), bridged(std::slice::from_ref(header)), None).unwrap();
    }
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &a).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &b).await, None);
    run.headers(a.addr(), &[]).await;
    assert_eq!(run.mock.sent_connections(), [a.conn(), b.conn()]);
    assert!(run.mock.reported_connections().is_empty());
}

#[tokio::test]
async fn stale_announcements_already_stored_are_not_reasked() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let peer = test_socket_address(1);
    run.headers(peer, &[]).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    assert!(events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })));

    let chain = Host::mined(2, 9);
    let known = core_hash(&chain[0]);
    let missing = core_hash(&chain[1]);
    for mixed in [false, true] {
        if mixed {
            run.manager.pending_announcements.insert(known, tokio::time::Instant::now());
        }
        let hash = if mixed {
            missing
        } else {
            known
        };
        run.manager
            .handle_message(
                run.mock.peer(peer),
                NetworkMessage::Inv(vec![Inventory::Block(hash)]).into(),
                &run.net,
            )
            .await
            .unwrap();
        assert!(run.manager.pending_announcements.contains_key(&known));
        if !mixed {
            run.host.send(&chain[..1]).await;
        }
        run.mock.clear_sent().await;
        tokio::time::advance(
            super::sync_manager::UNSOLICITED_HEADERS_WAIT_TIMEOUT + Duration::from_millis(1),
        )
        .await;
        run.manager.tick(&run.net).await.unwrap();
        assert_eq!(run.asked_from().await.len(), usize::from(mixed));
        assert!(run.manager.pending_announcements.is_empty());
    }
}

/// r1 6 (r2 4, r2-opus 3): C's bad-PoW reply waits behind a lower segment while C closes and
/// C' opens at C's address. When the segment is handed over, C alone is reported, by its
/// connection, and C' has no count. C's late unconnecting batch sends nothing either: its
/// `getheaders` is for C, which is closed, and never for C' at the same address.
#[tokio::test]
async fn a_buffered_batch_from_a_closed_connection_reaches_only_that_connection() {
    let mut run = Run::new().await;
    let addr = test_socket_address(2);
    let closed = run.mock.peer(addr);
    let chain = Host::mined(2, 9);
    two_segments(&mut run, &chain[0]);
    run.headers(addr, &[bad_pow(&chain[1])]).await;
    assert_eq!(run.manager.pipeline.total_buffered(), 1);
    run.mock.set_connected(1);
    run.mock.set_connected(2);
    let reconnect = run.mock.peer(addr);
    assert_ne!(chain_id(&closed), chain_id(&reconnect));

    run.mock.clear_sent().await;
    let drained = run.try_headers(test_socket_address(1), &chain[..1]).await;
    assert!(drained.is_ok(), "failed to hand the buffered reply to the task: {drained:?}");
    let unattached = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 1);
    run.io().offer(closed.clone(), bridged(&unattached), None).unwrap();
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[0].hash());
    assert_eq!(run.mock.reported_connections(), [(closed.conn(), Misbehaviour::InvalidHeader)]);
    assert!(run.asked_of().await.is_empty(), "a reply for C reached its address");
    assert!(run.mock.sent_connections().is_empty());
    assert_eq!(unconnecting_count(&mut run, &closed).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &reconnect).await, None);
    // C' is a peer of its own: its unconnecting batch is counted and answered under C' alone.
    let own = mine(dash_primitives::BlockHash::from([8; 32]), 1_000_000, 1, 1);
    run.headers(addr, &own).await;
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &closed).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &reconnect).await, Some(1));
    assert_eq!(run.mock.sent_connections(), [reconnect.conn()]);
}

/// A valid buffered reply from a closed connection is taken under that connection: it ends
/// that connection's count and no other.
#[tokio::test]
async fn a_buffered_valid_batch_ends_only_its_senders_count() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let addr = test_socket_address(2);
    let old = run.mock.peer(addr);
    let absent = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 1);
    run.headers(addr, &absent).await;
    run.settle().await;

    let chain = Host::mined(2, 9);
    two_segments(&mut run, &chain[0]);
    run.headers(addr, &chain[1..]).await;
    assert_eq!(run.manager.pipeline.total_buffered(), 1);
    run.mock.set_connected(1);
    run.mock.set_connected(2);
    let replacement = run.mock.peer(addr);
    assert_ne!(old.conn(), replacement.conn());
    run.headers(addr, &absent).await;
    run.settle().await;
    assert_eq!(unconnecting_count(&mut run, &old).await, Some(1));
    assert_eq!(unconnecting_count(&mut run, &replacement).await, Some(1));

    run.mock.clear_sent().await;
    let drained = run.try_headers(test_socket_address(1), &chain[..1]).await;
    assert!(drained.is_ok(), "failed to hand the buffered replies to the task: {drained:?}");
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[1].hash());
    assert_eq!(unconnecting_count(&mut run, &old).await, None);
    assert_eq!(unconnecting_count(&mut run, &replacement).await, Some(1));
    assert!(run.mock.sent_connections().is_empty());
}

#[tokio::test]
async fn a_bad_pow_header_reports_its_sender() {
    let mut run = Run::new().await;
    let sender = run.mock.peer(test_socket_address(1));
    let tip = run.status().tip;

    run.headers(sender.addr(), &[bad_pow(&Host::mined(1, 9)[0])]).await;
    run.settle().await;
    assert_eq!(run.status().tip, tip);
    assert_eq!(run.mock.reported_connections(), [(sender.conn(), Misbehaviour::InvalidHeader)]);
    assert!(run.mock.sent_connections().is_empty());
}

/// Headers that finished downloading reach the task on a tick, with no further message, and a
/// tick over the complete pipeline finishes the sync: nothing else would.
#[tokio::test]
async fn a_tick_hands_buffered_headers_to_the_task_and_completes() {
    let mut run = Run::new().await;
    let addr = test_socket_address(1);
    let sender = run.mock.peer(addr);
    let a = Host::mined(3, 1);
    // Mark the inbound batch as arrived before placing it directly in the pipeline.
    let batch = NetworkMessage::Headers(a.iter().map(|h| header_from_base(h.raw())).collect());
    run.mock.inject(addr, batch).await;
    if let Some(crate::network::Inbound::Message {
        request: Some(tag),
        ..
    }) = run.sub.recv().await
    {
        run.manager.pipeline.requests.answered(&tag, run.net.as_ref());
    }
    run.manager.pipeline.receive_headers(&a, Some(&sender)).unwrap();
    assert!(run.manager.pipeline.total_buffered() > 0);
    run.manager.tick(&run.net).await.unwrap();
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[2].hash(), "the tick handed the batch to the task");

    // The first empty reply was requested before the batch was stepped: its round is dropped.
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(run.headers(addr, &[]).await);
        run.settle().await;
        events.extend(run.manager.tick(&run.net).await.unwrap());
    }
    let completions =
        events.iter().filter(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })).count();
    assert_eq!(completions, 1, "{events:?}");
}

/// The sync to the tip, empty-answered from `addr`, and its completion.
async fn complete(run: &mut Run, sender: &PeerRef) -> Vec<SyncEvent> {
    let msg = InboundMessage::new(NetworkMessage::Headers(vec![])).with_sender(sender.clone());
    let mut events = run.manager.handle_message(sender.clone(), msg, &run.net).await.unwrap();
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    events
}

/// `BlockHeaderSyncComplete` carries the network's count of losses of every peer at the
/// completion, so the managers that wait on it can tell a completion from after a disconnect
/// from one before it whatever order they handle them in.
#[tokio::test]
async fn the_sync_completion_carries_the_connection_epoch() {
    let mut run = Run::new().await;
    for epoch in 0..3u64 {
        if epoch > 0 {
            run.mock.set_connected(0);
            let manager: &mut dyn SyncManager = &mut run.manager;
            manager.losses_handled(epoch);
            manager.stop_sync();
            run.mock.set_connected(1);
            run.manager.start_sync(&run.net).await.unwrap();
        }
        let sender = run.mock.peer(test_socket_address(1));
        let events = complete(&mut run, &sender).await;
        let completions: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                SyncEvent::BlockHeaderSyncComplete {
                    connection_epoch,
                    ..
                } => Some(*connection_epoch),
                _ => None,
            })
            .collect();
        assert_eq!(completions, [epoch], "{events:?}");
    }
}

/// DEC-2007 M2: the sync peer's completing reply, handled after the network counted the loss
/// of every peer but before this task handled it, completes nothing: it was computed on the
/// lost connection. The loss's re-sync then completes at the new count.
#[tokio::test]
async fn no_completion_from_a_lost_connection() {
    let mut run = Run::new().await;
    let sender = run.mock.peer(test_socket_address(1));
    run.mock.set_connected(0);
    let events = complete(&mut run, &sender).await;
    assert!(
        !events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })),
        "a completion from the lost connection: {events:?}"
    );

    let manager: &mut dyn SyncManager = &mut run.manager;
    manager.losses_handled(1);
    let gone = NetworkEvent::PeersUpdated {
        addresses: vec![],
        best_height: 0,
    };
    manager.handle_network_event(&gone, &run.net).await.unwrap();
    run.mock.set_connected(1);
    run.manager.start_sync(&run.net).await.unwrap();
    let sender = run.mock.peer(test_socket_address(1));
    let events = complete(&mut run, &sender).await;
    assert!(
        matches!(
            events.as_slice(),
            [SyncEvent::BlockHeaderSyncComplete {
                connection_epoch: 1,
                ..
            }]
        ),
        "{events:?}"
    );
}

/// The S6b-3 watch item (carries-S6): Y's announcement on the last hash of X's failed run draws
/// no blame, and X never answers its own. Y is asked once from the tip (DEC-2487), and the
/// announcement's `inv` recovers it too: I8 asks again from the published tip once the
/// announcement is stale, and the reply takes the chain to Y's header.
#[tokio::test]
async fn an_announcement_on_a_failed_runs_missing_hash_is_recovered() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let sync_peer = test_socket_address(1);
    let mut events = run.headers(sync_peer, &[]).await;
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    assert!(events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })));
    let anchor = block_hash_from_base(&run.status().tip.hash);

    let chain = Host::mined(3, 5);
    let (x, y) = (test_socket_address(2), test_socket_address(3));
    run.headers(x, &chain[1..2]).await;
    run.settle().await;
    run.headers(x, &[]).await;
    assert_eq!(run.asked_of().await, [(x, anchor)], "X's run is unconnecting");
    run.mock.clear_sent().await;

    let inv = NetworkMessage::Inv(vec![Inventory::Block(core_hash(&chain[2]))]);
    run.manager.handle_message(run.mock.peer(y), inv.into(), &run.net).await.unwrap();
    run.headers(y, &chain[2..]).await;
    run.settle().await;
    assert_eq!(run.asked_of().await, [(y, anchor)], "Y is asked once, from the tip");
    assert!(run.mock.misbehaved().is_empty(), "nor blamed");
    assert!(run.asked_from().await.is_empty());
    run.headers(y, &[]).await;

    tokio::time::advance(
        super::sync_manager::UNSOLICITED_HEADERS_WAIT_TIMEOUT + Duration::from_millis(1),
    )
    .await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [anchor], "I8 asks again from the published tip");
    run.headers(sync_peer, &chain).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[2].hash());
}

/// DEC-2487: Y's `headers` announcement on the last hash of X's failed run, with no `inv`, is
/// asked again of Y alone, from the tip, and blames no one; a second one while that request is
/// in flight draws none. Y's connection gone, its reconnect announcing is asked afresh, and its
/// answer takes the chain to Y's header, with no `PeerConnected` and no broker request.
#[tokio::test]
async fn a_header_announcement_on_a_failed_runs_missing_hash_is_asked_of_its_announcer() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let sync_peer = test_socket_address(1);
    let mut events = run.headers(sync_peer, &[]).await;
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    assert!(events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })));
    let anchor = block_hash_from_base(&run.status().tip.hash);

    let chain = Host::mined(3, 5);
    let (x, y) = (test_socket_address(2), test_socket_address(3));
    run.headers(x, &chain[1..2]).await;
    run.settle().await;
    run.headers(x, &[]).await;
    assert_eq!(run.asked_of().await, [(x, anchor)], "X's run is unconnecting");
    run.mock.clear_sent().await;

    run.headers(y, &chain[2..]).await;
    run.settle().await;
    assert_eq!(run.asked_of().await, [(y, anchor)], "Y alone is asked, from the tip");
    run.mock.clear_sent().await;
    run.headers(y, &chain[2..]).await;
    run.settle().await;
    assert!(run.asked_of().await.is_empty(), "one request in flight");

    let old = run.mock.peer(y);
    run.mock.set_connected(2);
    run.manager.tick(&run.net).await.unwrap();
    run.mock.set_connected(3);
    assert_ne!(chain_id(&old), chain_id(&run.mock.peer(y)));
    run.mock.clear_sent().await;
    run.headers(y, &chain[2..]).await;
    run.settle().await;
    assert_eq!(run.asked_of().await, [(y, anchor)], "the reconnect inherits nothing");
    run.headers(y, &chain).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[2].hash());
    assert!(run.mock.misbehaved().is_empty(), "no one is blamed");
    assert!(run.asked_from().await.is_empty(), "no broker request");
}

/// `peer` announces `headers` again: the `getheaders` it draws.
async fn announce(
    run: &mut Run,
    peer: SocketAddr,
    headers: &[Header],
) -> Vec<(SocketAddr, dashcore::BlockHash)> {
    run.mock.clear_sent().await;
    run.headers(peer, headers).await;
    run.settle().await;
    run.asked_of().await
}

/// DEC-2488 (1): the re-ask's flag on Y's connection stays set through Y's batches that store
/// nothing and aren't Y's own failure: an unscored `UnconnectingBatch` on the same failed run,
/// an empty batch (the empty reply a round hands over) and a batch the chain already has. Each
/// time, Y's next announcement on the run draws no second request. A batch that stores a header
/// clears it, and the next episode is asked again.
#[tokio::test]
async fn the_re_ask_stays_in_flight_until_its_connection_stores_a_header() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let sync_peer = test_socket_address(1);
    run.headers(sync_peer, &[]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    let anchor = block_hash_from_base(&run.status().tip.hash);
    let chain = Host::mined(11, 5);
    let (x, y) = (test_socket_address(2), test_socket_address(3));
    run.headers(x, &chain[1..2]).await;
    run.settle().await;
    run.headers(x, &[]).await;
    run.mock.clear_sent().await;
    run.headers(y, &chain[2..3]).await;
    run.settle().await;
    assert_eq!(run.asked_of().await, [(y, anchor)], "the first episode is asked");

    run.headers(y, &chain[2..]).await;
    run.settle().await;
    assert!(
        announce(&mut run, y, &chain[2..3]).await.is_empty(),
        "after an unscored UnconnectingBatch"
    );
    let peer = run.mock.peer(y);
    run.io().offer(peer, crate::bridge::headers::BridgedHeaders::default(), None).unwrap();
    run.settle().await;
    assert!(announce(&mut run, y, &chain[2..3]).await.is_empty(), "after an empty batch");

    run.headers(y, &chain[..1]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, chain[0].hash(), "Y's batch stored a header");
    let tip = core_hash(&chain[0]);
    assert_eq!(announce(&mut run, y, &chain[2..3]).await, [(y, tip)], "the next episode is asked");
    run.headers(y, &chain[..1]).await;
    run.settle().await;
    assert!(
        announce(&mut run, y, &chain[2..3]).await.is_empty(),
        "after a batch the chain already has"
    );
    assert!(run.mock.misbehaved().is_empty(), "no one is blamed");
}

/// DEC-2490: Y's own failure, an attributable `Unconnecting` refusal off a run nobody failed, is
/// answered but leaves the re-ask's flag on Y's connection set: while the first re-ask is
/// unanswered, Y's suppressed batches draw no second one, however they alternate with its own
/// refusals (DEC-2487 (1)).
#[tokio::test]
async fn a_connections_own_refusal_leaves_its_re_ask_in_flight() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let sync_peer = test_socket_address(1);
    run.headers(sync_peer, &[]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    let anchor = block_hash_from_base(&run.status().tip.hash);
    let chain = Host::mined(11, 5);
    let (x, y) = (test_socket_address(2), test_socket_address(3));
    run.headers(x, &chain[1..2]).await;
    run.settle().await;
    run.headers(x, &[]).await;
    assert_eq!(announce(&mut run, y, &chain[2..3]).await, [(y, anchor)], "the first episode");

    let own = Host::mined(3, 9);
    for _ in 0..2 {
        assert!(announce(&mut run, y, &own[1..2]).await.is_empty(), "older pin still on the wire");
        run.headers(y, &[]).await;
        assert_eq!(run.asked_of().await, [(y, anchor)], "Y's own refusal");
        assert!(announce(&mut run, y, &chain[2..3]).await.is_empty(), "no second re-ask");
    }
    assert!(run.mock.misbehaved().is_empty(), "no one is banned");
}

/// A Reanchor alone prompts a request from the lowered tip. A full reply continues
/// the requests until an empty reply ends them at the peer's tip.
#[tokio::test]
async fn after_a_reanchor_while_synced_the_manager_asks_from_the_lower_tip_to_the_peers_tip() {
    let mut run = Run::new().await;
    run.asked_from().await;
    let peer = test_socket_address(1);
    let mut events = run.headers(peer, &[]).await;
    run.settle().await;
    events.extend(run.manager.tick(&run.net).await.unwrap());
    assert!(events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })));

    let out = run.host.reanchor().reanchor(10005).await;
    assert!(matches!(out, ReanchorOutcome::Lowered(_, 10000)), "{out:?}");
    let low = run.status().tip;
    assert_eq!(low.height, 10000);
    let low_headers = mine(low.hash, 1_000_000, 2010, 3);
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [block_hash_from_base(&low.hash)]);
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "the first request is pending");
    run.headers(peer, &low_headers[..2000]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, low_headers[1999].hash());
    assert_eq!(run.asked_from().await, [core_hash(&low_headers[1999])]);
    run.headers(peer, &low_headers[2000..]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.status().tip.hash, low_headers[2009].hash());
    assert_eq!(run.asked_from().await, [core_hash(&low_headers[2009])]);
    run.headers(peer, &[]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "an empty reply ends the asks");
}

#[test_case(true; "pending batch")]
#[test_case(false; "no peers")]
#[tokio::test]
async fn reanchor_waits_for_the_chain_and_a_peer(pending_batch: bool) {
    let mut host = Host::new().await;
    let (ingress, mut replies, status) = host.chain_io();
    // Control when the manager can drain the reply, independent of the header task's timing.
    let (deliver, inbox) = mpsc::unbounded_channel();
    let mut run = Run::with_io(host, ChainIo::new(ingress, inbox, status), None).await;
    run.manager.start_sync(&run.net).await.unwrap();
    run.asked_from().await;
    tokio::join!(run.finish_tip(), async {
        deliver.send(replies.recv().await.unwrap()).unwrap();
    });

    let pending = if pending_batch {
        run.headers(test_socket_address(1), &Host::mined(1, 1)).await;
        Some(replies.recv().await.unwrap())
    } else {
        None
    };
    let out = run.host.reanchor().reanchor(10005).await;
    assert!(matches!(out, ReanchorOutcome::Lowered(_, 10000)), "{out:?}");
    if pending.is_none() {
        run.mock.set_connected(0);
    }
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "asked before the chain and a peer were ready");
    assert_eq!(run.mock.capped_requests_in_play(), 0, "queued a request before readiness");

    if let Some(reply) = pending {
        deliver.send(reply).unwrap();
        run.settle().await;
    } else {
        run.mock.set_connected(1);
    }
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [block_hash_from_base(&run.status().tip.hash)]);
}

impl Run {
    async fn unconnecting(&mut self, peer: SocketAddr) {
        let batch = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 1, 3);
        self.headers(peer, &batch).await;
        self.settle().await;
    }

    async fn fail_segment(&mut self) {
        use crate::network::{HeadersRequest, RequestKey, SubscriptionRequest};
        let tip = self.status().tip;
        let locator = block_hash_from_base(&tip.hash);
        let id = self.manager.pipeline.requests.id(&RequestKey::Headers(locator)).unwrap();
        for n in 0..3 {
            if n > 0 {
                self.sub
                    .send_request(HeadersRequest {
                        height: tip.height,
                        locator: vec![locator],
                    })
                    .unwrap();
            }
            self.mock.fail_write(id);
        }
        self.take_failure().await;
    }

    async fn take_failure(&mut self) {
        use crate::network::Inbound;
        use futures::FutureExt;
        let item = self.sub.recv().now_or_never().flatten();
        assert!(matches!(item, Some(Inbound::RequestFailed(_, _))), "{item:?}");
        self.manager.handle_capped(item.unwrap(), &self.net).await.unwrap();
    }
}

#[tokio::test]
async fn reask_follows_a_failed_segment() {
    let mut run = Run::new().await;
    let peer = test_socket_address(2);
    run.unconnecting(peer).await;
    assert!(run.asked_of().await.is_empty());
    run.fail_segment().await;
    assert_eq!(run.mock.sent_connections(), [run.mock.peer(peer).conn()]);
    assert!(run.mock.misbehaved().is_empty());
}

#[test_case(true; "behind segment")]
#[test_case(false; "behind pin")]
#[tokio::test]
async fn disconnected_waiting_reask_is_dropped(segment: bool) {
    let mut run = Run::new().await;
    let (first, waiting) = (test_socket_address(1), test_socket_address(2));
    if !segment {
        run.finish_tip().await;
        run.unconnecting(first).await;
    }
    run.unconnecting(waiting).await;
    assert!(run.manager.pinned.iter().any(|p| p.peer.addr() == waiting && p.id.is_none()));
    run.mock.set_connected(1);
    run.mock.set_connected(2);
    run.headers(first, &[]).await;
    assert!(run.manager.pinned.is_empty(), "an ask survived its connection");
    assert!(!run.asked_of().await.iter().any(|(addr, _)| *addr == waiting));
}

#[tokio::test]
async fn same_tip_announcements_go_to_each_connection_in_order() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let (first, next) = (test_socket_address(2), test_socket_address(3));
    for addr in [first, next] {
        run.manager
            .handle_network_event(&NetworkEvent::PeerConnected(addr), &run.net)
            .await
            .unwrap();
    }
    assert_eq!(run.mock.sent_connections(), [run.mock.peer(first).conn()]);
    run.headers(first, &[]).await;
    assert_eq!(
        run.mock.sent_connections(),
        [run.mock.peer(first).conn(), run.mock.peer(next).conn()]
    );
}

#[tokio::test]
async fn out_of_band_empty_headers_never_settles_a_pinned_reask() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let chain = run.host.chain(3, 1).await;
    run.manager.tick(&run.net).await.unwrap();
    let peer = test_socket_address(2);
    run.unconnecting(peer).await;
    let later = core_hash(&chain[1]);
    let pin = run.manager.pinned.front().unwrap();
    assert_ne!(pin.ask.locator_hashes[0], later);
    assert!(pin.ask.locator_hashes.contains(&later));
    run.headers(test_socket_address(3), &[]).await;
    assert_eq!(run.mock.capped_requests_in_play(), 1, "unrelated empty returned the credit");
    let fork = mine(chain[1].hash(), 2_000_000, 1, 7);
    run.headers(peer, &fork).await;
    assert!(run.manager.pinned.is_empty(), "a later locator reply left the reask live");
    assert_eq!(run.mock.capped_requests_in_play(), 0);
}

#[tokio::test]
async fn failed_request_reissued_after_backoff() {
    let mut run = Run::new().await;
    tokio::time::pause();
    let key = block_hash_from_base(&run.status().tip.hash);
    run.fail_segment().await;
    assert_eq!(run.asked_from().await, [key; 3], "retried before the delay");
    tokio::time::advance(Duration::from_millis(999)).await;
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty());
    tokio::time::advance(Duration::from_millis(1)).await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [key], "missing retry after the delay");
}

#[tokio::test]
async fn a_failed_pinned_reask_scores_nobody() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let peer = test_socket_address(2);
    run.unconnecting(peer).await;
    let id = run.manager.pinned.front().and_then(|pin| pin.id).unwrap();
    run.mock.fail_write(id);
    run.take_failure().await;
    assert!(run.mock.reported_connections().is_empty(), "a failed write scored its peer");
    assert!(run.manager.pinned.iter().any(|pin| pin.peer.addr() == peer && pin.id.is_none()));
}

#[test_case(false; "initialization")]
#[test_case(true; "resume")]
#[tokio::test]
async fn start_returns_the_previous_credit(resume: bool) {
    use crate::network::{Priority, RequestKey};
    use dashcore::network::message_blockdata::GetHeadersMessage;
    let mut run = Run::ready(Host::new().await, Some(std::num::NonZeroUsize::MIN)).await;
    let stale = dashcore::BlockHash::dummy(4);
    let tip = run.status().tip;
    let current = block_hash_from_base(&tip.hash);
    if resume {
        run.manager.pipeline.init(tip.height, current);
    }
    let ask = NetworkMessage::GetHeaders(GetHeadersMessage::new(
        vec![stale],
        dashcore::BlockHash::all_zeros(),
    ));
    run.manager
        .pipeline
        .requests
        .send(
            RequestKey::Headers(stale),
            0,
            ask,
            Priority::Headers,
            crate::network::ledger::RequestRoute::Any,
        )
        .unwrap();
    run.manager.start_sync(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [stale, current], "old request retained the only credit");
}

#[tokio::test]
async fn disconnect_returns_live_header_credits() {
    let mut run = Run::new().await;
    assert_eq!(run.mock.capped_requests_in_play(), 1);
    run.manager.stop_sync();
    assert_eq!(run.mock.capped_requests_in_play(), 0, "disconnect leaked a credit");
    run.manager.handle_capped(crate::network::Inbound::CreditAvailable, &run.net).await.unwrap();
    assert_eq!(run.mock.capped_requests_in_play(), 0, "a late credit wake reopened the request");
}

#[test_case(false; "replace")]
#[test_case(true; "reanchor")]
#[tokio::test]
async fn generation_change_returns_live_header_credits(reanchor: bool) {
    let host = if reanchor {
        Host::new().await
    } else {
        Host::replaceable().await
    };
    let mut run = Run::on(host, Some(std::num::NonZeroUsize::MIN)).await;
    let old = run.status().gen;
    run.asked_from().await;
    if reanchor {
        assert!(matches!(
            run.host.reanchor().reanchor(10005).await,
            ReanchorOutcome::Lowered(_, 10000)
        ));
    } else {
        run.host.replace().await;
    }
    assert_ne!(run.status().gen, old);
    run.manager.drain_chain(&run.net).await.unwrap();
    assert_eq!(run.mock.capped_requests_in_play(), 0, "old generation retained its credit");
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [block_hash_from_base(&run.status().tip.hash)]);
}

#[tokio::test]
async fn a_genesis_fork_reply_settles_the_tip_announcement() {
    use dashcore::network::constants::NetworkExt;
    let mut run = Run::new().await;
    run.finish_tip().await;
    let chain = run.host.chain(3, 1).await;
    run.manager.tick(&run.net).await.unwrap();
    let peer = test_socket_address(2);
    run.manager.handle_network_event(&NetworkEvent::PeerConnected(peer), &run.net).await.unwrap();
    let genesis = Network::Devnet.known_genesis_block_hash();
    let fork = mine(crate::bridge::headers::block_hash_to_base(&genesis), 1_000_000, 9, 2);
    run.headers(peer, &fork).await;
    assert!(run.manager.pinned.is_empty(), "the reply did not settle the tip announcement");
    let sent = run.mock.sent_to_messages().await;
    let NetworkMessage::GetHeaders(ask) = &sent[0].1 else {
        panic!("expected getheaders")
    };
    assert_eq!(ask.locator_hashes.first(), Some(&core_hash(&chain[2])));
    assert!(ask.locator_hashes.contains(&core_hash(&chain[1])));
    assert_eq!(ask.locator_hashes.last(), Some(&genesis));
    tokio::time::pause();
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert!(expired.culprits.is_empty());
    assert!(expired.unanswered.is_empty());
}

#[tokio::test]
async fn only_an_unanswered_tip_announcement_expires() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let answered = test_socket_address(2);
    let silent = test_socket_address(3);
    for peer in [answered, silent] {
        run.manager
            .handle_network_event(&NetworkEvent::PeerConnected(peer), &run.net)
            .await
            .unwrap();
    }
    run.headers(answered, &[]).await;
    tokio::time::pause();
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert_eq!(expired.culprits, [run.mock.peer(silent).id()].into());
    assert!(expired.unanswered.is_empty());
    run.take_failure().await;
    assert_eq!(run.mock.capped_requests_in_play(), 0);
}

#[test_case(false; "on connect")]
#[test_case(true; "on tick")]
#[tokio::test]
async fn reanchor_refreshes_a_cancelled_tip_announcement(tick: bool) {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let peer = test_socket_address(2);
    let connect = NetworkEvent::PeerConnected(peer);
    run.manager.handle_network_event(&connect, &run.net).await.unwrap();
    let old = run.status().tip.hash;
    assert_eq!(run.asked_of().await, [(peer, block_hash_from_base(&old))]);
    assert!(matches!(
        run.host.reanchor().reanchor(10005).await,
        ReanchorOutcome::Lowered(_, 10000)
    ));
    run.manager.drain_chain(&run.net).await.unwrap();
    assert!(!run.manager.announced_peers.contains(&peer), "cancelled announcement still recorded");
    assert_eq!(run.mock.capped_requests_in_play(), 0);
    if tick {
        run.manager.tick(&run.net).await.unwrap();
    } else {
        run.manager.handle_network_event(&connect, &run.net).await.unwrap();
        run.manager.tick(&run.net).await.unwrap();
    }
    let tip = run.status().tip.hash;
    assert_ne!(tip, old);
    assert_eq!(
        run.asked_of().await,
        [(peer, block_hash_from_base(&old)), (peer, block_hash_from_base(&tip))]
    );
    // Both wire asks receive a reply, including the orphan from before the reset.
    run.headers(peer, &[]).await;
    run.headers(peer, &[]).await;
    tokio::time::pause();
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert!(expired.culprits.is_empty());
    assert!(expired.unanswered.is_empty());
}

#[test_case(false; "after replace before tick")]
#[test_case(true; "during replace")]
#[tokio::test]
async fn a_connect_across_replace_announces_the_new_tip(during: bool) {
    let mut run = Run::on(Host::replaceable().await, None).await;
    run.finish_tip().await;
    let peer = test_socket_address(2);
    let event = NetworkEvent::PeerConnected(peer);
    if during {
        let (reached, ready) = tokio::sync::oneshot::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        run.host.storage.store().store().interleave(
            crate::storage::store::Point::ResetCommitted,
            move |_| {
                reached.send(()).unwrap();
                wait.recv().unwrap();
            },
        );
        tokio::join!(run.host.replace(), async {
            ready.await.unwrap();
            run.manager.handle_network_event(&event, &run.net).await.unwrap();
            resume.send(()).unwrap();
        });
    } else {
        run.host.replace().await;
        run.manager.handle_network_event(&event, &run.net).await.unwrap();
    }
    run.manager.tick(&run.net).await.unwrap();
    let hash = block_hash_from_base(&run.status().tip.hash);
    assert_eq!(run.asked_of().await, [(peer, hash)]);
    assert_eq!(run.mock.capped_requests_in_play(), 1, "the new tip ask must stay live");
    run.headers(peer, &[]).await;
    tokio::time::pause();
    let expired = run.mock.expire_after(Duration::from_secs(31)).await;
    assert!(expired.culprits.is_empty());
    assert!(expired.unanswered.is_empty());
}

#[tokio::test]
async fn a_tip_announcement_error_keeps_the_other_peers() {
    let mut run = Run::new().await;
    run.finish_tip().await;
    let peers = [test_socket_address(2), test_socket_address(3)];
    run.manager.reannounce.extend(peers.map(|addr| run.mock.peer(addr)));
    // A missing requester makes each send return an error after queuing its pin.
    run.manager.pipeline.requests = Default::default();
    assert!(run.manager.tick(&run.net).await.is_err());
    for addr in peers {
        assert!(run.manager.pinned.iter().any(|pin| pin.peer.addr() == addr));
    }
}

impl Run {
    /// The locator of the only `getheaders` sent since the last call.
    async fn asked_with(&self) -> Vec<dashcore::BlockHash> {
        let sent = self.mock.sent_messages().await;
        self.mock.clear_sent().await;
        match sent.as_slice() {
            [NetworkMessage::GetHeaders(ask)] => ask.locator_hashes.clone(),
            other => panic!("expected one getheaders: {other:?}"),
        }
    }

    /// The manager's only request asks from `base`'s tip and its stored ancestors. A peer that
    /// does not know that tip answers with `fork`, and the sync ends on it.
    async fn follows_at_once(&mut self, base: &[Header], fork: &[Header]) {
        let locator = self.asked_with().await;
        let stored: Vec<_> = base.iter().rev().map(core_hash).collect();
        assert!(locator.starts_with(&stored), "{locator:?}");
        assert_eq!(locator.last(), Some(&Network::Devnet.known_genesis_block_hash()));
        self.ends_on(fork, 0).await;
    }

    /// The peer asked from `hash`.
    fn asked_peer(&self, hash: dashcore::BlockHash) -> SocketAddr {
        self.mock.live_peer(&RequestKey::Headers(hash)).expect("a request under way").addr()
    }

    /// Answers the one open request as a peer on `chain` does, from the locator's first hash on
    /// it, and gives where that reply starts in `chain`.
    async fn served(&mut self, chain: &[Header]) -> usize {
        let locator = self.asked_with().await;
        let of =
            |hash: &dashcore::BlockHash| chain.iter().position(|header| core_hash(header) == *hash);
        let start = locator.iter().find_map(of).map_or(0, |known| known + 1);
        let reply = chain[start..].iter().take(super::manager::MAX_HEADERS_RESULTS);
        let reply: Vec<_> = reply.cloned().collect();
        self.headers(self.asked_peer(locator[0]), &reply).await;
        start
    }

    /// The seconds until the manager asks again, and what it asks.
    async fn waits(&mut self) -> (u64, Vec<dashcore::BlockHash>) {
        for seconds in 0..=60 {
            self.manager.tick(&self.net).await.unwrap();
            if !self.mock.sent_messages().await.is_empty() {
                return (seconds, self.asked_with().await);
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        panic!("nothing asked in a minute");
    }

    /// The manager asks from the tip of `base`, and [`Self::ends_with_nothing_more`].
    async fn ends_at_the_stored_tip(&mut self, base: &[Header]) {
        self.manager.tick(&self.net).await.unwrap();
        assert_eq!(self.asked_from().await, [core_hash(base.last().unwrap())]);
        self.ends_with_nothing_more(base).await;
    }

    /// Whichever peer the open request went to has nothing more: the sync ends at the tip of
    /// `base`.
    async fn ends_with_nothing_more(&mut self, base: &[Header]) {
        for id in [2, 3, 1] {
            self.headers(test_socket_address(id), &[]).await;
        }
        self.settle().await;
        let events = self.manager.tick(&self.net).await.unwrap();
        assert!(matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { .. }]), "{events:?}");
        assert_eq!(self.status().tip.hash, base.last().unwrap().hash());
        assert!(self.asked_from().await.is_empty(), "the finished sync asked again");
    }

    /// The peer answers the open request with `fork`, and up to `more` later ones with nothing:
    /// the sync ends on `fork`'s tip, and no request is left for the peer to be blamed for.
    async fn ends_on(&mut self, fork: &[Header], more: usize) {
        let peer = test_socket_address(1);
        self.headers(peer, fork).await;
        self.settle().await;
        let mut events = self.manager.tick(&self.net).await.unwrap();
        for _ in 0..more {
            if self.asked_from().await.is_empty() {
                break;
            }
            self.headers(peer, &[]).await;
            self.settle().await;
            events.extend(self.manager.tick(&self.net).await.unwrap());
        }
        let tip = self.status().tip;
        assert_eq!(tip.hash, fork.last().unwrap().hash());
        assert!(
            matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { tip_height, .. }] if tip_height == tip.height),
            "{events:?}"
        );
        assert!(self.asked_from().await.is_empty(), "the finished sync asked again");
        tokio::time::pause();
        let expired = self.mock.expire_after(Duration::from_secs(31)).await;
        assert!(expired.culprits.is_empty() && expired.unanswered.is_empty());
    }
}

#[tokio::test]
async fn a_restart_on_a_replaced_tip_needs_one_request() {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::on(host, None).await;
    run.follows_at_once(&a, &replacing(&a, 2, 2)).await;
}

#[test_case(true; "once synced")]
#[test_case(false; "during the sync")]
#[tokio::test]
async fn a_resume_on_a_replaced_tip_needs_one_request(synced: bool) {
    let mut run = Run::new().await;
    let peer = test_socket_address(1);
    let a = Host::mined(3, 1);
    run.headers(peer, &a).await;
    run.settle().await;
    if synced {
        run.finish_tip().await;
        assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    }
    run.mock.set_connected(0);
    run.manager.losses_handled(1);
    run.manager.handle_network_event(&no_peers(), &run.net).await.unwrap();
    run.mock.clear_sent().await;
    run.mock.set_connected(3);
    run.manager.handle_network_event(&one_peer(peer), &run.net).await.unwrap();
    run.follows_at_once(&a, &replacing(&a, 2, 2)).await;
}

/// The task refuses the fork a re-ask is answered with, which leaves the published state as it
/// was: the tip is asked again, but not before the wait has passed.
#[tokio::test]
async fn a_re_ask_answered_with_a_refused_fork_is_repeated_after_a_wait() {
    let (mut run, a) = asking_above_the_published_tip().await;
    let peer = test_socket_address(1);
    run.headers(peer, &[]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [core_hash(&a[2])]);
    run.headers(peer, &[bad_pow(&replacing(&a, 2, 1)[0])]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[2].hash());
    tokio::time::pause();
    run.manager.tick(&run.net).await.unwrap();
    assert!(run.asked_from().await.is_empty(), "asked again at once for one state");
    tokio::time::advance(super::manager::REASK_WAIT).await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [core_hash(&a[2])]);
}

/// Once synced, a catch-up request answered from a fork with more work leaves the manager
/// caught up on that fork, with nothing asked again.
#[tokio::test]
async fn a_catch_up_answered_from_a_fork_is_caught_up_on_it() {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::on(host, None).await;
    run.finish_tip().await;
    assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    run.asked_from().await;
    let peer = test_socket_address(1);
    let ahead = NetworkEvent::PeersUpdated {
        addresses: vec![peer],
        best_height: run.status().tip.height + 1,
    };
    run.manager.handle_network_event(&ahead, &run.net).await.unwrap();
    assert_eq!(run.asked_with().await[..2], [core_hash(&a[2]), core_hash(&a[1])]);
    let fork = replacing(&a, 2, 2);
    run.headers(peer, &fork).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    let s = run.status();
    assert_eq!(s.tip.hash, fork[1].hash());
    assert!(s.caught_up && !s.behind, "{s:?}");
    assert_eq!(run.manager.state(), crate::sync::SyncState::Synced);
    assert!(run.asked_from().await.is_empty(), "asked again after the fork's round");
}

/// `n` stored headers, asked on from: a round's request names the tip they end at.
async fn stored(n: usize) -> (Run, Vec<Header>) {
    let (run, a) = stored_unasked(n).await;
    assert_eq!(run.asked_from().await, [core_hash(&a[n - 1])]);
    (run, a)
}

/// [`stored`], with the request still to be read.
async fn stored_unasked(n: usize) -> (Run, Vec<Header>) {
    let host = Host::new().await;
    let a = Host::mined(n as u32, 1);
    for part in a.chunks(super::manager::MAX_HEADERS_RESULTS) {
        host.send(part).await;
    }
    (Run::on(host, None).await, a)
}

/// A full reply of headers the chain already has leaves the tip and ends no round: a header on
/// the tip that nobody asked for does not take the answered request's place.
#[tokio::test]
async fn a_full_reply_of_stored_headers_ends_no_round() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    run.headers(test_socket_address(1), &a[..n]).await;
    run.settle().await;
    let asked = [&a[n + 9], &a[n - 1], &a[n - 2]].map(core_hash);
    assert_eq!(run.asked_with().await[..3], asked, "not asked on from the reply's end");
    run.headers(run.asked_peer(asked[0]), &a[..n]).await;
    run.settle().await;
    assert!(run.asked_from().await.is_empty(), "asked again before the retry delay");
    let next = replacing(&a, n + 10, 1);
    run.headers(test_socket_address(2), &next).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    let s = run.status();
    assert_eq!(s.tip.hash, next[0].hash());
    assert!(!s.caught_up && events.is_empty(), "ended by an unrequested header: {s:?}");
    assert_eq!(run.asked_from().await, [core_hash(&next[0])]);
}

/// The same while the request that asks on from the reply's end is under way: a header on the tip
/// from another peer does not end that request's round.
#[tokio::test]
async fn an_unrequested_header_does_not_end_the_round_of_a_request_under_way() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    run.headers(run.asked_peer(tip), &a[..n]).await;
    run.settle().await;
    let asked = run.asked_peer(tip);
    run.mock.clear_sent().await;
    let next = replacing(&a, n + 10, 1);
    let other = [1, 2].map(test_socket_address).into_iter().find(|peer| *peer != asked).unwrap();
    run.headers(other, &next).await;
    run.settle().await;
    let s = run.status();
    assert_eq!(s.tip.hash, next[0].hash());
    assert!(!s.caught_up, "ended by an unrequested header: {s:?}");
    assert_eq!(run.asked_from().await, [core_hash(&next[0])]);
    // The cancelled request is answered first, and the next one was asked at the older tip.
    let tip = core_hash(&next[0]);
    run.headers(asked, &[]).await;
    run.headers(run.asked_peer(tip), &[]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await, [tip]);
    let chain = [&a[..], &next[..]].concat();
    run.ends_with_nothing_more(&chain).await;
}

/// A fork that starts more than a full reply above the locator's hash it is answered from: the
/// first reply ends on the stored chain, and the sync goes on from there to the fork's end.
#[test_case(4200, 2058, [95, 2095, 4095]; "2058 below the tip")]
#[test_case(8300, 4106, [99, 2099, 4099]; "4106 below the tip")]
#[tokio::test]
async fn a_fork_above_stored_headers_is_followed_to_its_end(
    n: usize,
    depth: usize,
    starts: [usize; 3],
) {
    let (mut run, a) = stored_unasked(n).await;
    let mut chain = a[..n - depth].to_vec();
    chain.extend(replacing(&a, n - depth, depth as u32 + 5));
    for start in starts {
        assert_eq!(run.served(&chain).await, start);
        run.settle().await;
        run.manager.tick(&run.net).await.unwrap();
    }
    while run.status().tip.hash != chain[n + 4].hash() {
        assert!(run.served(&chain).await > starts[2]);
        run.settle().await;
        run.manager.tick(&run.net).await.unwrap();
    }
    while run.manager.state() != crate::sync::SyncState::Synced {
        assert_eq!(run.served(&chain).await, chain.len());
        run.settle().await;
        run.manager.tick(&run.net).await.unwrap();
    }
    assert_eq!(run.status().tip.hash, chain[n + 4].hash());
}

/// A peer that answers with the same stored headers again is not asked on from them again. The
/// stored tip is asked after a delay that doubles up to 30 s, each time from another peer, and
/// a peer on the stored chain ends the sync.
#[tokio::test]
async fn a_repeated_stored_reply_is_asked_ever_later_and_elsewhere() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    let ancestors = [tip, core_hash(&a[n + 8])];
    for delay in [1, 2, 4, 8, 16, 30, 30] {
        run.headers(run.asked_peer(tip), &a[..n]).await;
        run.settle().await;
        assert_eq!(run.asked_with().await[..2], [tip, core_hash(&a[n - 1])]);
        let peer = run.asked_peer(tip);
        tokio::time::pause();
        run.headers(peer, &a[..n]).await;
        let (waited, asked) = run.waits().await;
        assert_eq!((waited, &asked[..2]), (delay, &ancestors[..]));
        assert_ne!(run.asked_peer(tip), peer, "the same peer asked again");
        tokio::time::resume();
    }
    run.ends_with_nothing_more(&a).await;
}

/// A full reply that leaves `base` after `keep` headers with one the chain refuses.
fn refused_from(base: &[Header], keep: usize) -> Vec<Header> {
    let bad = bad_pow(&replacing(base, keep, 1)[0]);
    let more = super::manager::MAX_HEADERS_RESULTS - keep - 1;
    let rest = mine(bad.hash(), 1_000_000 + (keep as u32 + 1) * 601, more as u32, 9);
    [&base[..keep], &[bad], &rest].concat()
}

impl Run {
    /// Whichever peer the request from `tip` went to answers with `fork`, which is followed
    /// and then left: `tip` is asked again.
    async fn leaves(&mut self, fork: &[Header], tip: dashcore::BlockHash) {
        self.headers(self.asked_peer(tip), fork).await;
        let end = core_hash(fork.last().unwrap());
        assert_eq!(self.asked_from().await, [end], "a new fork was not followed");
        let late = self.asked_peer(end);
        self.settle().await;
        self.headers(late, &[]).await;
        assert_eq!(self.asked_from().await, [tip]);
    }
}

/// The first header of a reply that starts below the fork is on the stored chain, so it does
/// not name the fork: another one from the same place is followed after the first was left. A
/// fork that was left is followed again once the chain has another tip.
#[tokio::test]
async fn only_the_fork_that_was_left_is_not_followed() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    run.leaves(&refused_from(&a, 5), tip).await;
    let left = refused_from(&a, 8);
    run.leaves(&left, tip).await;
    let next = replacing(&a, n + 10, 1);
    run.headers(run.asked_peer(tip), &next).await;
    run.settle().await;
    let tip = core_hash(&next[0]);
    assert_eq!(run.asked_from().await, [tip]);
    run.leaves(&left, tip).await;
}

/// The forks left last are the ones remembered: of nine, only the first is followed again.
#[tokio::test]
async fn a_bounded_number_of_left_forks_is_remembered() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    let forks: Vec<_> =
        (1..=super::pipeline::LEFT_FORKS + 1).map(|keep| refused_from(&a, keep)).collect();
    for fork in &forks {
        run.leaves(fork, tip).await;
    }
    tokio::time::pause();
    run.headers(run.asked_peer(tip), &forks[1]).await;
    let (waited, asked) = run.waits().await;
    assert_eq!((waited, asked[0]), (1, tip), "followed the oldest fork remembered");
    tokio::time::resume();
    run.settle().await;
    run.leaves(&forks[0], tip).await;
}

/// Peers that answer in turn with two forks that were left: the stored tip is asked after a delay
/// that doubles up to 30 s, each time from another peer.
#[tokio::test]
async fn a_left_fork_is_asked_ever_later_and_elsewhere() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    let left = [5, 8].map(|keep| refused_from(&a, keep));
    for fork in &left {
        run.leaves(fork, tip).await;
    }
    for (delay, left) in [1, 2, 4, 8, 16, 30, 30].into_iter().zip(left.iter().cycle()) {
        let peer = run.asked_peer(tip);
        tokio::time::pause();
        run.headers(peer, left).await;
        let (waited, asked) = run.waits().await;
        assert_eq!((waited, asked[0]), (delay, tip));
        assert_ne!(run.asked_peer(tip), peer, "the same peer asked again");
        tokio::time::resume();
        run.settle().await;
    }
}

/// A peer that connects ends the wait that useless replies of the others made long: the ledger
/// has it to choose from at once.
#[tokio::test]
async fn a_peer_that_connects_ends_the_grown_wait() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let tip = core_hash(&a[n + 9]);
    let left = refused_from(&a, 5);
    run.leaves(&left, tip).await;
    tokio::time::pause();
    for connects in [false, false, false, true] {
        run.headers(run.asked_peer(tip), &left).await;
        if connects {
            let connected = NetworkEvent::PeerConnected(test_socket_address(3));
            run.manager.handle_network_event(&connected, &run.net).await.unwrap();
        }
        let (waited, asked) = run.waits().await;
        assert_eq!((waited == 0, asked[0]), (connects, tip));
    }
}

/// A fork whose first full reply has less work than the stored chain is asked on from its last
/// header, not from the stored tip again, until it has more.
#[tokio::test]
async fn a_fork_longer_than_a_reply_is_followed_to_its_end() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 5).await;
    let peer = test_socket_address(1);
    let fork = Host::mined(n as u32 + 10, 9);
    run.headers(peer, &fork[..n]).await;
    run.settle().await;
    assert_eq!(run.status().tip.hash, a[n + 4].hash());
    let asked = [&fork[n - 1], &a[n + 4], &a[n + 3]].map(core_hash);
    assert_eq!(run.asked_with().await[..3], asked);
    run.ends_on(&fork[n..], 1).await;
}

/// The chain refuses a header in the middle of a full fork reply: the next request asks from
/// the stored tip again, and a peer on the stored chain ends the sync there. The reply still
/// under way for the fork ends nothing, and nothing waits for it.
#[test_case(true; "the late reply comes")]
#[test_case(false; "the late reply never comes")]
#[tokio::test]
async fn a_refused_fork_is_left_for_the_stored_tip(answered: bool) {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 5).await;
    let peer = test_socket_address(1);
    let mut fork = Host::mined(11, 9);
    fork[10] = bad_pow(&fork[10]);
    fork.extend(mine(fork[10].hash(), 1_000_000 + 11 * 601, n as u32 - 11, 9));
    run.headers(peer, &fork).await;
    let late = run.asked_peer(core_hash(&fork[n - 1]));
    run.settle().await;
    assert_eq!(run.mock.misbehaved(), [(peer, Misbehaviour::InvalidHeader)]);
    assert_eq!(run.asked_from().await, [core_hash(&fork[n - 1])]);
    if !answered {
        run.manager.tick(&run.net).await.unwrap();
        assert_eq!(run.asked_from().await, [core_hash(&a[n + 4])]);
        return;
    }
    run.headers(late, &[]).await;
    run.ends_at_the_stored_tip(&a).await;
}

/// A fork that grows past the window without more work than the stored chain is left, and a
/// peer that answers with it again is not followed.
#[tokio::test]
async fn a_fork_past_the_window_is_left_for_the_stored_tip() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 10).await;
    let peer = test_socket_address(1);
    let fork = Host::mined(n as u32 + 5, 9);
    run.headers(peer, &fork[..n]).await;
    run.settle().await;
    run.manager.pipeline.fork_window = n as u32 + 4;
    run.headers(peer, &fork[n..]).await;
    let late = run.asked_peer(core_hash(&fork[n + 4]));
    run.settle().await;
    let asked = [&fork[n - 1], &fork[n + 4]].map(core_hash);
    assert_eq!(run.asked_from().await, asked);
    run.manager.pipeline.fork_window = crate::client::chain::HEADER_WINDOW;
    run.headers(late, &[]).await;
    let tip = core_hash(&a[n + 9]);
    assert_eq!(run.asked_from().await, [tip]);
    run.headers(run.asked_peer(tip), &fork[..n]).await;
    run.settle().await;
    assert!(run.asked_from().await.is_empty(), "followed a fork it had left");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
    tokio::time::resume();
    run.ends_at_the_stored_tip(&a).await;
}

/// A fork from below the window is not followed: the stored tip is asked again after a delay.
#[tokio::test]
async fn a_fork_from_below_the_window_is_not_followed() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 5).await;
    run.manager.pipeline.fork_window = n as u32 + 4;
    run.headers(test_socket_address(1), &Host::mined(n as u32, 9)).await;
    run.settle().await;
    assert!(run.asked_from().await.is_empty());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
    tokio::time::resume();
    run.ends_at_the_stored_tip(&a).await;
}

/// The peers go away after a full reply of a fork that still has less work. The next peer is
/// asked from the fork with the stored tip behind it, and ends the sync there.
#[tokio::test]
async fn a_fork_whose_peer_goes_away_ends_at_the_stored_tip() {
    let n = super::manager::MAX_HEADERS_RESULTS;
    let (mut run, a) = stored(n + 5).await;
    let peer = test_socket_address(1);
    let fork = Host::mined(n as u32, 9);
    run.headers(peer, &fork).await;
    run.settle().await;
    run.mock.set_connected(0);
    run.manager.losses_handled(1);
    run.manager.handle_network_event(&no_peers(), &run.net).await.unwrap();
    run.mock.clear_sent().await;
    run.mock.set_connected(3);
    run.manager.handle_network_event(&one_peer(peer), &run.net).await.unwrap();
    let asked = [&fork[n - 1], &a[n + 4], &a[n + 3]].map(core_hash);
    assert_eq!(run.asked_with().await[..3], asked);
    run.ends_with_nothing_more(&a).await;
}

/// A sync asks its later batches with the ancestors of the tip it started at, so a peer on a
/// fork near the tip answers with headers the chain already has. The next request goes on from
/// the last of them, and the fork's own headers answer it.
#[tokio::test]
async fn a_fork_far_above_the_first_locator_is_reached() {
    let mut run = Run::new().await;
    let start = block_hash_from_base(&run.status().tip.hash);
    let peer = test_socket_address(1);
    let n = super::manager::MAX_HEADERS_RESULTS;
    let a = Host::mined(n as u32 + 10, 1);
    for part in a.chunks(n) {
        run.asked_from().await;
        run.headers(peer, part).await;
        run.settle().await;
    }
    assert_eq!(run.asked_with().await[..2], [core_hash(&a[n + 9]), start]);
    run.headers(peer, &a[..n]).await;
    run.settle().await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_with().await[..2], [core_hash(&a[n + 9]), core_hash(&a[n - 1])]);
    let fork = [&a[n..n + 5], &replacing(&a, n + 5, 10)].concat();
    run.ends_on(&fork, 0).await;
}

/// A fork without more work than the stored chain leaves the tip as it is, and the peer that
/// answered with it has nothing better: the sync ends at the stored tip.
#[tokio::test]
async fn a_fork_with_no_more_work_ends_the_sync_at_the_stored_tip() {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::on(host, None).await;
    run.asked_from().await;
    run.headers(test_socket_address(1), &replacing(&a, 2, 1)).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    assert!(matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { .. }]), "{events:?}");
    assert_eq!(run.status().tip.hash, a[2].hash());
}

/// A full reply that starts at a fork has more headers behind it: the sync goes on from the
/// fork's tip.
#[tokio::test]
async fn a_full_fork_reply_is_continued_from_its_tip() {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::on(host, None).await;
    run.asked_from().await;
    let peer = test_socket_address(1);
    let fork = replacing(&a, 2, super::manager::MAX_HEADERS_RESULTS as u32);
    run.headers(peer, &fork).await;
    run.settle().await;
    let tip = fork.last().unwrap();
    assert_eq!(run.status().tip.hash, tip.hash());
    assert!(run.manager.tick(&run.net).await.unwrap().is_empty());
    assert_eq!(run.asked_from().await, [core_hash(tip)]);
    // The first request was declared before the chain took the fork, so its round is dropped.
    run.headers(peer, &[]).await;
    run.settle().await;
    assert!(run.manager.tick(&run.net).await.unwrap().is_empty());
    assert_eq!(run.asked_from().await, [core_hash(tip)]);
    run.headers(peer, &[]).await;
    run.settle().await;
    let events = run.manager.tick(&run.net).await.unwrap();
    assert!(matches!(events[..], [SyncEvent::BlockHeaderSyncComplete { .. }]), "{events:?}");
}

/// The stored tip was replaced below a checkpoint the client does not have yet: the sync goes
/// on from the tip the chain chooses, and from its own tip only after the retry delay.
#[test_case(2; "followed")]
#[test_case(1; "not followed")]
#[tokio::test]
async fn a_fork_reply_below_a_checkpoint_moves_the_first_segment(n: u32) {
    let host = Host::new().await;
    let a = host.chain(3, 1).await;
    let mut run = Run::ready(host, None).await;
    two_segments(&mut run, &Host::mined(1, 5)[0]);
    run.manager.set_state(crate::sync::SyncState::Syncing);
    run.manager.send_pending(&run.net).await.unwrap();
    assert_eq!(run.asked_from().await[0], core_hash(&a[2]));
    let fork = replacing(&a, 2, n);
    run.headers(test_socket_address(1), &fork).await;
    run.settle().await;
    tokio::time::pause();
    run.manager.tick(&run.net).await.unwrap();
    if n == 2 {
        assert_eq!(run.asked_with().await[..2], [core_hash(&fork[1]), core_hash(&fork[0])]);
        return;
    }
    assert!(run.asked_from().await.is_empty(), "asked again before the retry delay");
    tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
    run.manager.tick(&run.net).await.unwrap();
    assert_eq!(run.asked_with().await[..2], [core_hash(&a[2]), core_hash(&a[1])]);
}

/// What is wrong with a reply.
#[derive(Clone, Copy)]
enum Fault {
    ProofOfWork,
    NotContinuous,
    Unconnecting,
    Checkpoint,
}

/// `headers` as a peer's `headers2` or `headers` reaches the manager.
fn received(headers: &[Header], compressed: bool) -> InboundMessage {
    let core: Vec<_> = headers.iter().map(|h| header_from_base(h.raw())).collect();
    if !compressed {
        return InboundMessage::new(NetworkMessage::Headers(core));
    }
    let mut state = CompressionState::new();
    let headers2 = Headers2Message::new(core.iter().map(|h| state.compress(h)).collect());
    InboundMessage::decompressed(&headers2).expect("it decompresses")
}

/// A bad reply draws the same answer as `headers2` and as `headers`: whether its sender is
/// banned, how many `getheaders` go to it, its unconnecting count, and how many of the reply's
/// headers the chain takes.
#[test_case(Fault::ProofOfWork, (true, 0, None, 1); "proof of work")]
#[test_case(Fault::NotContinuous, (false, 0, None, 0); "not continuous")]
#[test_case(Fault::Unconnecting, (false, 1, Some(1), 0); "unconnecting")]
#[test_case(Fault::Checkpoint, (true, 0, None, 0); "checkpoint")]
#[tokio::test]
async fn a_bad_reply_draws_the_same_answer_in_either_message(
    fault: Fault,
    expected: (bool, usize, Option<u32>, usize),
) {
    for compressed in [true, false] {
        let mut run = Run::new().await;
        let tip = run.status().tip;
        let mut reply = Host::mined(3, 9);
        match fault {
            Fault::ProofOfWork => {
                reply[1] = bad_pow(&reply[1]);
                reply.truncate(2);
            }
            Fault::NotContinuous => {
                reply.remove(1);
            }
            Fault::Unconnecting => {
                reply = mine(dash_primitives::BlockHash::from([7; 32]), 1_000_000, 2, 3);
            }
            Fault::Checkpoint => {
                two_segments(&mut run, &Host::mined(1, 1)[0]);
            }
        }
        let peer = run.mock.peer(test_socket_address(2));
        let msg = received(&reply, compressed);
        run.manager.handle_message(peer.clone(), msg, &run.net).await.unwrap();
        run.settle().await;
        if matches!(fault, Fault::Unconnecting) {
            run.headers(test_socket_address(1), &[]).await;
        }

        let taken = run.status().tip.height - tip.height;
        let answer = (
            run.mock.reported_connections() == [(peer.conn(), Misbehaviour::InvalidHeader)],
            run.asked_of().await.len(),
            unconnecting_count(&mut run, &peer).await,
            taken as usize,
        );
        assert_eq!(answer, expected, "compressed: {compressed}");
        assert!(expected.0 || run.mock.reported_connections().is_empty());
    }
}

/// A received header is hashed once from the message to the chain, by `dash-consensus`: a
/// `headers2` one while it is decompressed, a `headers` one by the manager (BL-172). The
/// decompression, the manager and the header task run on the test's thread, whose hashes are
/// counted.
#[cfg(all(feature = "__x11-count", debug_assertions))]
mod hash_once {
    use dash_consensus::hash::x11_calls as consensus_x11;
    use dashcore::hashes::hash_x11::x11_calls as dashcore_x11;

    use super::*;

    #[test_case::test_case(true; "headers2")]
    #[test_case::test_case(false; "headers")]
    #[tokio::test]
    async fn a_received_header_is_hashed_once_on_its_way_to_the_chain(compressed: bool) {
        let mut run = Run::new().await;
        let mined = Host::mined(20, 1);
        let core: Vec<_> = mined.iter().map(|h| header_from_base(h.raw())).collect();
        let mut state = CompressionState::new();
        let headers2 = Headers2Message::new(core.iter().map(|h| state.compress(h)).collect());
        let peer = run.mock.peer(test_socket_address(1));

        let before = (dashcore_x11::count(), consensus_x11::count());
        let msg = if compressed {
            InboundMessage::decompressed(&headers2).expect("it decompresses")
        } else {
            InboundMessage::new(NetworkMessage::Headers(core))
        };
        run.manager.handle_message(peer, msg, &run.net).await.unwrap();
        run.settle().await;
        let after = (dashcore_x11::count(), consensus_x11::count());

        assert_eq!(run.status().tip.hash, mined[19].hash(), "the chain took them");
        assert_eq!((after.0 - before.0, after.1 - before.1), (0, 20));
    }

    /// Neither does asking on from a full reply of a fork hash any of its headers again.
    #[tokio::test]
    async fn a_fork_replys_headers_are_hashed_once() {
        let host = Host::new().await;
        let a = host.chain(3, 1).await;
        let mut run = Run::on(host, None).await;
        run.asked_from().await;
        let n = super::super::manager::MAX_HEADERS_RESULTS;
        let fork = replacing(&a, 2, n as u32);

        let before = (dashcore_x11::count(), consensus_x11::count());
        run.headers(test_socket_address(1), &fork).await;
        run.settle().await;
        let after = (dashcore_x11::count(), consensus_x11::count());

        assert_eq!(run.status().tip.hash, fork[n - 1].hash(), "the chain took them");
        assert_eq!((after.0 - before.0, after.1 - before.1), (0, n as u64));
    }
}
