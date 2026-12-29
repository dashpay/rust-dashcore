use super::manager::{PinnedAsk, MAX_HEADERS_RESULTS};
use super::pipeline::{Fork, ACTIVE_SEGMENT_WINDOW};
use crate::bridge::headers::{block_hash_from_base, BridgedHeaders};
use crate::client::config::DEFAULT_MAX_PEERS;
use crate::error::SyncResult;
use crate::network::{Inbound, PeerRef, RequestKey, SubCap, Subscription};
use crate::network::{InboundMessage, MessageType, NetworkEvent, NetworkManager};
use crate::storage::{BlockHeaderStorage, MetadataStorage};
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    BlockHeadersManager, ManagerIdentifier, ProgressPercentage, SyncEvent, SyncManager,
    SyncManagerProgress, SyncState,
};
use async_trait::async_trait;
use dash_consensus::Header;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::GetHeadersMessage;
use dashcore::BlockHash;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Timeout waiting for unsolicited header messages after a block announcement.
pub(super) const UNSOLICITED_HEADERS_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

const HEADER_REQUEST_WINDOW: usize = ACTIVE_SEGMENT_WINDOW + 2 * DEFAULT_MAX_PEERS as usize;

impl<H: BlockHeaderStorage, M: MetadataStorage> BlockHeadersManager<H, M> {
    async fn tip_locator(&self) -> SyncResult<Option<(u32, Vec<BlockHash>)>> {
        match &self.chain {
            Some(io) => Ok(io.ingress.tip_locator()?),
            None => {
                let tip = self.tip().await?;
                Ok(Some((tip.height(), vec![*tip.hash()])))
            }
        }
    }

    pub(super) async fn reopen_for_catchup(&mut self) -> SyncResult<bool> {
        let Some((height, locator)) = self.tip_locator().await? else {
            return Ok(false);
        };
        let settled = self.chain.as_ref().is_none_or(|io| io.settled());
        self.pipeline.reopen_at_locator(height, locator, settled);
        Ok(true)
    }

    /// Asks on from the last of a full fork reply's `headers`, whether or not the chain takes
    /// the fork yet: its first headers can have less work than the chain. Not from below the
    /// headers the chain keeps in memory. The locator's last step among them is 8,201 headers
    /// below the tip, so a fork from below that is not reached.
    async fn ask_on_from(&mut self, asked: &RequestKey, headers: &[Header]) -> bool {
        let (Some(io), Some(first), Some(last)) = (&self.chain, headers.first(), headers.last())
        else {
            return false;
        };
        let last = block_hash_from_base(&last.hash());
        let tip = io.status().tip;
        let kept = tip.height.saturating_sub(self.pipeline.fork_window);
        let storage = self.header_storage.read().await;
        let stored = async |hash| storage.get_header_height_by_hash(&hash).await;
        let Ok(ended) = stored(last).await else {
            return false;
        };
        if let Some(height) = ended {
            // The reply ends on the stored chain, so it has not reached the fork. The segment
            // keeps its tip and asks on from there while each such reply ends higher.
            let Some(locator) = self.pipeline.locator_below(asked) else {
                return false;
            };
            let from = match locator.first() {
                Some(hash) if *asked != RequestKey::Headers(*hash) => {
                    stored(*hash).await.ok().flatten()
                }
                _ => None,
            };
            let higher =
                *asked != RequestKey::Headers(last) && from.is_none_or(|from| height > from);
            if headers.len() < MAX_HEADERS_RESULTS || height < kept || !higher {
                return false;
            }
            let Some(next) = io.ingress.locator_of(&last) else {
                return false;
            };
            *locator = next;
            return true;
        }
        let Ok(Some(parent)) = stored(block_hash_from_base(&first.raw().prev_hash())).await else {
            return false;
        };
        let (mut start, mut end) = (0, headers.len() - 1);
        while start < end {
            let middle = (start + end) / 2;
            if matches!(stored(block_hash_from_base(&headers[middle].hash())).await, Ok(Some(_))) {
                start = middle + 1;
            } else {
                end = middle;
            }
        }
        let fork = Fork {
            first: block_hash_from_base(&headers[start].hash()),
            parent: parent + start as u32,
        };
        let height = parent + headers.len() as u32;
        let tip = block_hash_from_base(&tip.hash);
        fork.parent >= kept && self.pipeline.follow_fork(asked, fork, height, last, tip)
    }

    async fn announce_tip(
        &mut self,
        peer: PeerRef,
        network: &dyn NetworkManager,
    ) -> SyncResult<()> {
        if self.announced_peers.contains(&peer.addr()) || !network.connection_open(&peer) {
            return Ok(());
        }
        let (_, locator) = self.tip_locator().await?.unwrap_or_default();
        let tip = locator.first().copied().filter(|tip| {
            !self.pipeline.tip_segment_has_pending_request()
                || self.pipeline.requests.id(&RequestKey::Headers(*tip)).is_some()
        });
        let Some(tip) = tip else {
            if !self.reannounce.contains(&peer) {
                self.reannounce.push(peer);
            }
            return Ok(());
        };
        tracing::info!("Announcing tip {tip} to new peer {}", peer.addr());
        self.announced_peers.insert(peer.addr());
        let ask = GetHeadersMessage::new(locator, BlockHash::all_zeros());
        self.pinned.push_back(PinnedAsk::new(peer, ask, true));
        self.send_pinned(network)
    }
}

#[async_trait]
impl<H: BlockHeaderStorage, M: MetadataStorage> SyncManager for BlockHeadersManager<H, M> {
    fn identifier(&self) -> ManagerIdentifier {
        ManagerIdentifier::BlockHeader
    }

    fn state(&self) -> SyncState {
        self.progress.state()
    }

    fn set_state(&mut self, state: SyncState) {
        self.progress.set_state(state);
    }

    fn update_target_height(&mut self, height: u32) {
        self.progress.update_target_height(height);
    }

    fn wanted_message_types(&self) -> &'static [MessageType] {
        &[MessageType::Headers, MessageType::Inv]
    }

    async fn subscription(&mut self, network: &Arc<dyn NetworkManager>) -> Option<Subscription> {
        let cap = SubCap::for_kind(MessageType::Headers);
        assert!(cap.requests.get() >= HEADER_REQUEST_WINDOW);
        let kinds = self.wanted_message_types();
        Some(self.pipeline.requests.subscribe(network, kinds, cap).await)
    }

    async fn handle_capped(
        &mut self,
        item: Inbound,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.check_generation();
        match item {
            Inbound::Message {
                peer,
                msg,
                request,
            } => {
                let mut msg = Arc::unwrap_or_clone(msg);
                let tip = self
                    .pipeline
                    .tip_declared()
                    .and_then(|hash| self.pipeline.requests.id(&RequestKey::Headers(hash)));
                let tip_reply = request.as_ref().is_some_and(|tag| Some(tag.id) == tip);
                if let Some(tag) = request {
                    let live = self.pipeline.requests.id(&tag.member) == Some(tag.id);
                    let headers = msg.bridged_headers().map_or(&[][..], BridgedHeaders::as_slice);
                    let fork = live
                        && headers.first().is_some_and(|first| {
                            let parent = block_hash_from_base(&first.raw().prev_hash());
                            self.pipeline.starts_fork(&tag.member, parent)
                        });
                    self.pinned.retain(|pin| pin.id != Some(tag.id));
                    let ends = tip_reply && headers.len() < MAX_HEADERS_RESULTS;
                    if fork && !ends {
                        // Its key's delay grows until the segment asks from another tip.
                        self.pipeline.requests.received(&tag, network.as_ref());
                    } else {
                        self.pipeline.requests.answered(&tag, network.as_ref());
                    }
                    if fork {
                        self.fork_round_from(tag.id);
                    }
                    if fork && ends {
                        self.pipeline.mark_tip_complete();
                    } else if fork && !self.ask_on_from(&tag.member, headers).await {
                        // Asked again from the tip the chain chooses, or later when it keeps its
                        // own: with the locator read anew, as one from the start of a long sync
                        // gets the same headers again.
                        self.pipeline.forget_locator(&tag.member);
                        self.pipeline.requests.retry_after_failure(tag.member, Some(peer.id()));
                        self.fork_offered = true;
                    }
                }
                if tip_reply || !matches!(&*msg, NetworkMessage::Headers(h) if h.is_empty()) {
                    self.answered = tip.filter(|_| tip_reply);
                    return self.handle_message(peer, msg, network).await;
                }
            }
            Inbound::RequestFailed(failure, _) => {
                let pin = self
                    .pinned
                    .iter()
                    .position(|pin| pin.id == Some(failure.id))
                    .and_then(|index| self.pinned.remove(index));
                let conn = pin.map(|mut pin| {
                    let conn = pin.peer.id();
                    pin.id = None;
                    self.pinned.push_back(pin);
                    conn
                });
                self.pipeline.requests.failed(failure, conn);
            }
            Inbound::CreditAvailable => {}
        }
        self.send_pending(network).await?;
        Ok(vec![])
    }

    fn on_disconnect(&mut self) {
        self.reset_requests();
        self.reannounce.clear();
        self.pending_announcements.clear();
        self.announced_peers.clear();
    }

    async fn start_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        self.progress.set_state(SyncState::Syncing);

        self.reset_requests();
        if !self.pipeline.is_initialized() {
            let tip = self.tip().await?;
            self.pipeline.init(tip.height(), *tip.hash());

            tracing::info!(
                "Starting parallel header sync from {} ({} segments)",
                tip.height(),
                self.pipeline.segment_count()
            );
        } else {
            // Resume path: if we previously synced past the tip the open-ended
            // segment is marked complete and `send_pending` would skip it.
            // Reset it so a fresh GetHeaders is fired from the preserved
            // `current_tip_hash`. No-op if the tip is still mid-sync.
            self.pipeline.reset_tip_segment();
            tracing::info!(
                "Resuming parallel header sync ({} segments, {} buffered)",
                self.pipeline.segment_count(),
                self.pipeline.total_buffered()
            );
        }

        // Send initial batch of requests
        let sent = self.send_pending(network).await?;
        tracing::info!("Pipeline: declared {} new request(s)", sent);

        Ok(vec![SyncEvent::SyncStart {
            identifier: self.identifier(),
        }])
    }

    async fn handle_message(
        &mut self,
        peer: PeerRef,
        mut msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if let Some(headers) = msg.bridged_headers() {
            let events = self.handle_headers_pipeline(peer, headers.as_slice(), network).await?;
            self.drain_chain(network).await?;
            return Ok(events);
        }
        match &*msg {
            NetworkMessage::Inv(inv) => {
                self.handle_inventory(inv, network).await?;
                Ok(vec![])
            }

            _ => Ok(vec![]),
        }
    }

    async fn handle_sync_event(
        &mut self,
        _event: &SyncEvent,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        Ok(vec![])
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        self.drain_chain(network).await?;
        if let Some(io) = &mut self.chain {
            io.reconcile(network.as_ref());
        }
        if !self.pipeline.is_initialized() {
            return Ok(vec![]);
        }

        if self.state() == SyncState::Syncing {
            // Take, refill, then store — the same order `handle_headers_pipeline`
            // uses, since draining can expose a segment the refill should pick
            // up in this pass rather than the next one.
            let ready_batches = self.pipeline.take_ready_to_store();

            let sent = self.send_pending(network).await?;
            if sent > 0 {
                tracing::debug!("Tick: pipeline declared {} new request(s)", sent);
            }

            // Promotion is otherwise reachable only from `handle_headers_pipeline`,
            // i.e. only when a `Headers` message arrives — so a sync has no way to
            // finish itself once the final segment completes, because no further
            // `Headers` will come. That is not hypothetical: a testnet restore was
            // found frozen with 1,046,289 headers buffered in memory and the stored
            // tip stuck at 1,474,000, peers connected and chain locks still
            // arriving, until the app was restarted. Retrying on the 100ms tick
            // makes a missed promotion self-heal whatever caused it to be missed.
            self.store_ready_batches(ready_batches, None)?;
            return self.finalize_sync_if_complete(network).await;
        }

        // Post-sync: check for stale block announcements
        if self.state() == SyncState::Synced {
            if self.generation_catchup
                && (self.chain.as_ref().is_some_and(|io| !io.settled())
                    || network.connected_count().await == 0)
            {
                return Ok(vec![]);
            }
            for peer in std::mem::take(&mut self.reannounce) {
                if let Err(e) = self.announce_tip(peer, network.as_ref()).await {
                    tracing::warn!("Tip announcement failed: {e}");
                }
            }
            if self.generation_catchup {
                if !self.pipeline.tip_segment_has_pending_request()
                    && !self.reopen_for_catchup().await?
                {
                    return Ok(vec![]);
                }
                self.generation_catchup = false;
            }
            self.send_pending(network).await?;
            let now = Instant::now();
            let mut stale: Vec<BlockHash> = self
                .pending_announcements
                .iter()
                .filter(|(_, announced_at)| {
                    now.duration_since(**announced_at) > UNSOLICITED_HEADERS_WAIT_TIMEOUT
                })
                .map(|(hash, _)| *hash)
                .collect();

            if !stale.is_empty() {
                let store = self.header_storage.read().await;
                // A failed lookup counts as missing: the hash is re-asked, as before I8.
                for hash in &stale {
                    match store.get_header_height_by_hash(hash).await {
                        Ok(Some(_)) => _ = self.pending_announcements.remove(hash),
                        Ok(None) => {}
                        Err(e) => tracing::warn!("Announced block {hash}: lookup failed: {e}"),
                    }
                }
                stale.retain(|hash| self.pending_announcements.contains_key(hash));
            }
            if !stale.is_empty() && self.reopen_for_catchup().await? {
                tracing::info!(
                    "Sending fallback GetHeaders for {} stale announcements",
                    stale.len()
                );

                self.send_pending(network).await?;

                for hash in stale {
                    self.pending_announcements.remove(&hash);
                }
            }
            if self.first_start_waits() {
                self.reask(network).await?;
            }
        }

        Ok(vec![])
    }

    async fn handle_network_event(
        &mut self,
        event: &NetworkEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match event {
            NetworkEvent::PeerConnected(address) => {
                self.check_generation();
                if self.state() == SyncState::Synced && self.pipeline.is_initialized() {
                    if let Some(peer) = network
                        .connected_peer_refs()
                        .await
                        .into_iter()
                        .find(|p| p.addr() == *address)
                    {
                        self.announce_tip(peer, network.as_ref()).await?;
                    }
                } else if self.state() == SyncState::Syncing {
                    // Delays grew with what the other peers sent, which says nothing of this one.
                    self.pipeline.requests.retry_at_once();
                }
            }
            NetworkEvent::PeerDisconnected(address) => {
                self.announced_peers.remove(address);
            }
            NetworkEvent::PeersUpdated {
                addresses,
                best_height,
            } => {
                self.progress.update_target_height(*best_height);
                // The height is only a restart hint, so a failed write must not skip the peer change.
                if let Err(e) = self
                    .metadata_storage
                    .write()
                    .await
                    .store_last_target_height(self.progress.target_height())
                    .await
                {
                    tracing::warn!("Failed to store the last target height: {}", e);
                }
                if addresses.is_empty() {
                    self.stop_sync();
                } else {
                    if self.state() == SyncState::WaitingForConnections {
                        return self.start_sync(network).await;
                    }
                    // When already synced but behind peer height, request missing headers
                    if self.state() == SyncState::Synced
                        && *best_height > self.progress.tip_height()
                        && !self.pipeline.tip_segment_has_pending_request()
                    {
                        tracing::info!(
                            "Peer height {} > our height {}, requesting headers to catch up",
                            best_height,
                            self.progress.tip_height()
                        );
                        // Reset tip segment and send requests via pipeline
                        self.reopen_for_catchup().await?;
                        self.send_pending(network).await?;
                    }
                }
            }
            NetworkEvent::SubscriberStalled {
                ..
            }
            | NetworkEvent::PinnedPeerFailing {
                ..
            } => {}
        }
        Ok(vec![])
    }

    fn progress(&self) -> SyncManagerProgress {
        let mut progress = self.progress.clone();
        progress.update_buffered(self.pipeline.total_buffered());
        SyncManagerProgress::BlockHeaders(progress)
    }

    fn tracked_peers(&self) -> Option<Vec<SocketAddr>> {
        Some(self.announced_peers.iter().copied().collect())
    }

    fn losses_handled(&mut self, count: u64) {
        self.losses_handled = count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientConfig;

    #[test]
    fn default_header_cap_covers_segments_announcements_and_reasks() {
        let peers = ClientConfig::default().max_peers as usize;
        assert_eq!(HEADER_REQUEST_WINDOW, ACTIVE_SEGMENT_WINDOW + peers + peers);
        assert!(SubCap::for_kind(MessageType::Headers).requests.get() >= HEADER_REQUEST_WINDOW);
    }
}
