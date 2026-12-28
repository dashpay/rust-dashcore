use crate::error::SyncResult;
use crate::network::{InboundMessage, MessageType, NetworkEvent, NetworkManager};
use crate::storage::{BlockHeaderStorage, MetadataStorage};
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    BlockHeadersManager, ManagerIdentifier, ProgressPercentage, SyncEvent, SyncManager,
    SyncManagerProgress, SyncState,
};
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::GetHeadersMessage;
use dashcore::BlockHash;
use std::iter;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Timeout waiting for unsolicited header messages after a block announcement.
pub(super) const UNSOLICITED_HEADERS_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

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

    fn on_disconnect(&mut self) {
        // Segment state is kept so a reconnect resumes where the peer left off; the
        // network manager re-queues the in-flight requests itself.
        self.pending_announcements.clear();
        self.announced_peers.clear();
    }

    async fn start_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        self.progress.set_state(SyncState::Syncing);

        if !self.pipeline.is_initialized() {
            let tip = self.tip().await?;
            let ancestors = self.locator_ancestors().await?;
            self.pipeline.init(tip.height(), *tip.hash(), ancestors);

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
            self.pipeline.forget_declared();
            tracing::info!(
                "Resuming parallel header sync ({} segments, {} buffered)",
                self.pipeline.segment_count(),
                self.pipeline.total_buffered()
            );
        }

        // Send initial batch of requests
        let sent = self.pipeline.send_pending(network).await?;
        tracing::info!("Pipeline: declared {} new request(s)", sent);

        Ok(vec![SyncEvent::SyncStart {
            identifier: self.identifier(),
        }])
    }

    async fn handle_message(
        &mut self,
        peer: SocketAddr,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match &*msg {
            NetworkMessage::Headers(headers) => {
                let hashed_headers: Vec<crate::types::HashedBlockHeader> =
                    if let Some(hashes) = msg.header_hashes() {
                        if hashes.len() != headers.len() {
                            return Err(crate::error::SyncError::InvalidState(format!(
                                "headers2 hash count mismatch: {} headers, {} hashes",
                                headers.len(),
                                hashes.len()
                            )));
                        }
                        headers
                            .iter()
                            .zip(hashes)
                            .map(|(header, hash)| {
                                crate::types::HashedBlockHeader::with_trusted_hash(*header, *hash)
                            })
                            .collect()
                    } else {
                        headers.iter().map(crate::types::HashedBlockHeader::from).collect()
                    };
                // Always route through pipeline when initialized
                self.handle_headers_pipeline(peer, &hashed_headers, network).await
            }

            NetworkMessage::Inv(inv) => {
                self.handle_inventory(inv, network).await?;
                Ok(vec![])
            }

            _ => Ok(vec![]),
        }
    }

    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match event {
            SyncEvent::HeadersBackfillNeeded {
                height,
            } => {
                self.floor = Some(*height);
                self.extend_down().await?;
            }
            SyncEvent::ChainLockReceived {
                chain_lock,
                validated: true,
            } => self.chain_locked = self.chain_locked.max(chain_lock.block_height),
            _ => {}
        }
        Ok(vec![])
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        self.extend_down().await?;
        if !self.pipeline.is_initialized() {
            return Ok(vec![]);
        }
        self.store_completed_below().await?;
        self.pipeline.send_below(network).await;

        if self.state() == SyncState::Syncing {
            // Take, refill, then store — the same order `handle_headers_pipeline`
            // uses, since draining can expose a segment the refill should pick
            // up in this pass rather than the next one.
            let ready_batches = self.pipeline.take_ready_to_store();

            let sent = self.pipeline.send_pending(network).await?;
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
            let mut events = self.store_ready_batches(ready_batches).await?;
            events.extend(self.finalize_sync_if_complete(network).await?);
            return Ok(events);
        }

        // Post-sync: check for stale block announcements
        if self.state() == SyncState::Synced {
            let now = Instant::now();
            let stale: Vec<BlockHash> = self
                .pending_announcements
                .iter()
                .filter(|(_, announced_at)| {
                    now.duration_since(**announced_at) > UNSOLICITED_HEADERS_WAIT_TIMEOUT
                })
                .map(|(hash, _)| *hash)
                .collect();

            if !stale.is_empty() {
                tracing::info!(
                    "Sending fallback GetHeaders for {} stale announcements",
                    stale.len()
                );

                // Reset tip segment and send requests via pipeline
                self.pipeline.reset_tip_segment();
                self.pipeline.send_pending(network).await?;

                for hash in stale {
                    self.pending_announcements.remove(&hash);
                }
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
                // When synced, send GetHeaders to new peers so Dash Core learns our tip
                // and sends header announcements instead of inv. Skip when the
                // pipeline has an active catch-up request to avoid the empty
                // response prematurely completing the tip segment.
                if self.state() == SyncState::Synced
                    && self.pipeline.is_initialized()
                    && !self.announced_peers.contains(address)
                    && !self.pipeline.tip_segment_has_pending_request()
                {
                    let tip = self.tip().await?;
                    let locator =
                        iter::once(*tip.hash()).chain(self.locator_ancestors().await?).collect();
                    tracing::info!("Announcing tip {} to new peer {}", tip.height(), address);
                    // Peer-pinned send: this must reach THIS peer so it learns our
                    // tip, not whichever peer the router would otherwise pick.
                    network
                        .send_to(
                            *address,
                            NetworkMessage::GetHeaders(GetHeadersMessage::new(
                                locator,
                                BlockHash::all_zeros(),
                            )),
                        )
                        .await;
                    self.announced_peers.insert(*address);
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
                        self.pipeline.reset_tip_segment();
                        self.pipeline.send_pending(network).await?;
                    }
                }
            }
        }
        Ok(vec![])
    }

    fn progress(&self) -> SyncManagerProgress {
        let mut progress = self.progress.clone();
        progress.update_buffered(self.pipeline.total_buffered());
        SyncManagerProgress::BlockHeaders(progress)
    }
}
