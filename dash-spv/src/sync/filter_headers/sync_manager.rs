use crate::error::SyncResult;
use crate::network::{InboundMessage, MessageType, NetworkEvent, NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage};
use crate::sync::filter_headers::pipeline::FilterHeadersPipeline;
use crate::sync::progress::ProgressPercentage;
use crate::sync::sync_manager::default_handle_network_event;
use crate::sync::{
    FilterHeadersManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use crate::SyncError;
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use std::net::SocketAddr;
use std::sync::Arc;

#[async_trait]
impl<H: BlockHeaderStorage, FH: FilterHeaderStorage> SyncManager for FilterHeadersManager<H, FH> {
    fn identifier(&self) -> ManagerIdentifier {
        ManagerIdentifier::FilterHeader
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
        &[MessageType::CfHeaders]
    }

    fn on_disconnect(&mut self) {
        self.pipeline = FilterHeadersPipeline::default();
        self.checkpoint_start_height = None;
        self.block_headers_synced = false;
    }

    async fn handle_message(
        &mut self,
        peer: SocketAddr,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Released whatever comes of the reply: a reply that matches nothing must not leave
        // its key settled, and a batch still wanted is declared again.
        if let NetworkMessage::CFHeaders(cfheaders) = &*msg {
            network.release_request(RequestKey::CfHeaders(cfheaders.stop_hash)).await;
            if self.pipeline.receive_below(peer, cfheaders) {
                return self.store_lower_batches(network).await;
            }
        }

        // Match response to get start height
        let Some((start_height, cfheaders)) = self.pipeline.match_response(&msg) else {
            if self.pipeline.is_complete() {
                if let Some(event) = self.try_complete_sync() {
                    return Ok(vec![event]);
                }
            }
            return Ok(vec![]);
        };

        if self.is_distrusted(peer).await {
            network.reject_reply(RequestKey::CfHeaders(cfheaders.stop_hash), peer).await;
            self.pipeline.send_pending(network).await?;
            return Ok(vec![]);
        }

        // Not buffered, since it would cost all batches above it when its turn comes.
        if !self.is_usable(&cfheaders, start_height).await? {
            tracing::warn!("Useless CFHeaders batch at {} from {}", start_height, peer);
            network.reject_reply(RequestKey::CfHeaders(cfheaders.stop_hash), peer).await;
            self.strike(peer, network).await;
            self.pipeline.send_pending(network).await?;
            return Ok(vec![]);
        }

        let mut events = Vec::new();

        // Try to receive (may buffer if out of order)
        if let Some(data) = self.pipeline.receive(start_height, peer, cfheaders) {
            // In order - process it, then any buffered batches that become ready
            let mut ready_batches = vec![(start_height, peer, data)];
            while let Some((height, sender, data)) = ready_batches.pop() {
                let count = self.process_cfheaders(sender, &data, height).await?;
                if count == 0 {
                    return Err(SyncError::Network(
                        "CFHeaders batch contained no headers".to_string(),
                    ));
                }

                // Advance and capture any buffered batch that is now ready
                ready_batches.extend(self.pipeline.advance(count));
                self.progress
                    .update_current_height(self.pipeline.next_expected().saturating_sub(1));

                tracing::debug!(
                    "Processed {} filter headers at {}, now at {}/{}",
                    count,
                    height,
                    self.progress.current_height(),
                    self.progress.block_header_tip_height()
                );

                events.push(SyncEvent::FilterHeadersStored {
                    start_height: height,
                    end_height: height + count.saturating_sub(1),
                    tip_height: self.progress.current_height(),
                });
            }
        } else {
            tracing::debug!(
                "Buffered out-of-order CFHeaders at {} (expecting {})",
                start_height,
                self.pipeline.next_expected()
            );
        }

        self.pipeline.send_pending(network).await?;

        if self.pipeline.is_complete() {
            if let Some(event) = self.try_complete_sync() {
                events.push(event);
            }
        }

        Ok(events)
    }

    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match event {
            SyncEvent::BlockHeaderSyncComplete {
                tip_height,
            } => {
                self.block_headers_synced = true;
                self.handle_new_headers(*tip_height, network).await
            }
            SyncEvent::BlockHeadersStored {
                tip_height,
            } => self.handle_new_headers(*tip_height, network).await,
            SyncEvent::FilterMismatch {
                height,
                peer,
            } => {
                self.checks.suspect(*peer, *height);
                Ok(vec![])
            }
            _ => Ok(vec![]),
        }
    }

    async fn handle_network_event(
        &mut self,
        event: &NetworkEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if let NetworkEvent::PeersUpdated {
            addresses,
            ..
        } = event
        {
            self.checks.set_peers(addresses);
        }
        default_handle_network_event(self, event, network).await
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        let rejected = self.check(network).await?;
        if !rejected.is_empty() {
            return Ok(rejected);
        }
        self.extend_down().await?;
        self.pipeline.send_pending(network).await?;

        // Re-read the block-header tip and extend from here if it moved.
        //
        // `handle_new_headers` — the only thing that ever extends the
        // CFHeaders queue — runs solely off `BlockHeaderSyncComplete` and
        // `BlockHeadersStored`. Header storage can advance without either
        // reaching this manager: a segment that completes out of order
        // promotes a run of buffered headers, and on a mainnet scan that is
        // how the last stretch of the chain lands. When it does, this
        // manager keeps the target it was last told about, its queue drains,
        // and nothing re-arms it — filter headers stop for good while block
        // headers, ChainLocks and inv announcements carry on, so the client
        // looks alive while sync is frozen. Observed on a mainnet restore:
        // the queue was last extended to height 2_398_000, block headers
        // reached 2_523_515 twenty-four minutes later, and filter headers
        // never moved again.
        //
        // Same fix as promoting finished header segments from the tick
        // (#960): trust the tick, not the message.
        if let Some(tip) = self.stored_block_header_tip().await {
            if tip > self.progress.block_header_tip_height() {
                return self.handle_new_headers(tip, network).await;
            }
        }

        Ok(vec![])
    }

    fn progress(&self) -> SyncManagerProgress {
        SyncManagerProgress::FilterHeaders(self.progress.clone())
    }
}
