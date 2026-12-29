use crate::client::chain::{ChainSub, SubItem};
use crate::error::SyncResult;
use crate::network::PeerRef;
use crate::network::{
    Inbound, InboundMessage, MessageType, Misbehaviour, NetworkManager, RequestKey, SubCap,
    Subscription, CFHEADERS_RESP_BYTES,
};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage};
use crate::sync::filter_headers::pipeline::FilterHeadersPipeline;
use crate::sync::progress::ProgressPercentage;
use crate::sync::requests::initial_requests;
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    FilterHeadersManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use crate::SyncError;
use async_trait::async_trait;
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

    async fn subscription(&mut self, network: &Arc<dyn NetworkManager>) -> Option<Subscription> {
        let cap = SubCap::for_kind(MessageType::CfHeaders);
        // The pipeline fills this flow bound, including batches waiting for a connection.
        assert!(cap.requests.get() >= initial_requests(CFHEADERS_RESP_BYTES));
        Some(self.requests.subscribe(network, &[MessageType::CfHeaders], cap).await)
    }

    async fn handle_capped(
        &mut self,
        item: Inbound,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match item {
            Inbound::Message {
                peer,
                msg,
                request,
            } => {
                if let Some(tag) = request {
                    if !self.requests.received(&tag, network.as_ref()) {
                        return Ok(vec![]);
                    }
                    if let dashcore::network::message::NetworkMessage::CFHeaders(batch) = &**msg {
                        if batch.filter_hashes.is_empty() {
                            network.misbehaving(&peer, Misbehaviour::InvalidCfHeaders);
                            self.requests.retry_after_failure(tag.member, Some(peer.id()));
                            return Ok(vec![]);
                        }
                        self.pipeline.tagged_senders.insert(batch.stop_hash, peer.clone());
                    }
                }
                return self.handle_message(peer, Arc::unwrap_or_clone(msg), network).await;
            }
            Inbound::RequestFailed(failure, _) => self.requests.failed(failure, None),
            Inbound::CreditAvailable => {}
        }
        self.pipeline.send_pending(&mut self.requests)?;
        Ok(vec![])
    }

    fn on_disconnect(&mut self) {
        self.requests.reset();
        self.pipeline = FilterHeadersPipeline::default();
        self.checkpoint_start_height = None;
    }

    async fn start_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        self.set_state(SyncState::WaitForEvents);
        let mut events = vec![SyncEvent::SyncStart {
            identifier: self.identifier(),
        }];
        // The block-header task may have caught up after this disconnect and
        // emitted its completion before this task got to the disconnect. That
        // event has been handled and will not come again, so resume from it
        // here rather than wait for it.
        if self.block_headers_synced(network.disconnects()) {
            let tip = self.progress.block_header_tip_height();
            events.extend(self.handle_new_headers(tip, network).await?);
        }
        Ok(events)
    }

    async fn handle_message(
        &mut self,
        _peer: PeerRef,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Match response to get start height
        let Some((start_height, cfheaders)) = self.pipeline.match_response(&msg) else {
            if self.pipeline.is_complete() {
                if let Some(event) = self.try_complete_sync(network.disconnects()) {
                    return Ok(vec![event]);
                }
            }
            return Ok(vec![]);
        };

        // An untagged reply can supply a wanted batch before its routed peer answers.
        if !self.pipeline.tagged_senders.contains_key(&cfheaders.stop_hash) {
            self.requests.cancel(&RequestKey::CfHeaders(cfheaders.stop_hash));
        }

        let mut events = Vec::new();

        // Try to receive (may buffer if out of order)
        if let Some(data) = self.pipeline.receive(start_height, cfheaders) {
            // In order - process it, then any buffered batches that become ready
            let mut ready_batches = vec![(start_height, data)];
            while let Some((height, data)) = ready_batches.pop() {
                let sender = self.pipeline.tagged_senders.remove(&data.stop_hash);
                let key = RequestKey::CfHeaders(data.stop_hash);
                let count = match self.process_cfheaders(&data, height).await? {
                    Ok(Some(count)) => count,
                    Ok(None) => {
                        let tip = self.header_storage.read().await.get_tip_height().await;
                        events.extend(self.replan(tip.unwrap_or(0), network).await?);
                        break;
                    }
                    Err(rejected) => {
                        tracing::warn!(
                            "Rejected CFHeaders batch at {}, requesting it again: {}",
                            height,
                            rejected.reason
                        );
                        if let Some(sender) = sender {
                            if rejected.by_sender {
                                network.misbehaving(&sender, Misbehaviour::InvalidCfHeaders);
                            }
                            self.requests.retry_after_failure(key, Some(sender.id()));
                        }
                        self.pipeline.requeue_rejected(height, data.stop_hash);
                        break;
                    }
                };
                self.requests.cancel(&key);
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

        self.pipeline.send_pending(&mut self.requests)?;

        if self.pipeline.is_complete() {
            if let Some(event) = self.try_complete_sync(network.disconnects()) {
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
                connection_epoch,
            } => {
                self.header_gate.record(*connection_epoch, network.disconnects());
                self.handle_new_headers(*tip_height, network).await
            }
            SyncEvent::BlockHeadersStored {
                tip_height,
            } => self.handle_new_headers(*tip_height, network).await,
            _ => Ok(vec![]),
        }
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        self.pipeline.send_pending(&mut self.requests)?;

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

    fn take_chain_sub(&mut self) -> Option<ChainSub> {
        self.chain.take()
    }

    async fn handle_chain_item(
        &mut self,
        item: SubItem,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.on_chain_item(item, network).await
    }
}
