use super::pipeline::MAX_DECLARED_AHEAD;
use crate::client::chain::{ChainSub, SubItem};
use crate::error::{StorageError, SyncResult};
use crate::network::PeerRef;
use crate::network::{
    Inbound, InboundMessage, MessageType, Misbehaviour, NetworkManager, RequestKey, SubCap,
    Subscription,
};
use crate::storage::{BlockHeaderStorage, BlockStorage};
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    BlocksManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use crate::types::HashedBlock;
use crate::validation::{BlockValidator, Validator};
use crate::SyncError;
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use key_wallet_manager::{FilterMatchKey, WalletId, WalletInterface};
use std::collections::BTreeSet;
use std::sync::Arc;

#[async_trait]
impl<H: BlockHeaderStorage, B: BlockStorage, W: WalletInterface + 'static> SyncManager
    for BlocksManager<H, B, W>
{
    fn identifier(&self) -> ManagerIdentifier {
        ManagerIdentifier::Block
    }

    fn state(&self) -> SyncState {
        self.progress.state()
    }

    fn set_state(&mut self, state: SyncState) {
        self.progress.set_state(state);
    }

    fn wanted_message_types(&self) -> &'static [MessageType] {
        &[MessageType::Block]
    }

    async fn subscription(&mut self, network: &Arc<dyn NetworkManager>) -> Option<Subscription> {
        let cap = SubCap::for_kind(MessageType::Block);
        assert!(cap.requests.get() >= MAX_DECLARED_AHEAD + 4);
        Some(self.pipeline.requests.subscribe(network, self.wanted_message_types(), cap).await)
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
                    if !self.pipeline.requests.received(&tag, network.as_ref()) {
                        if let NetworkMessage::Block(block) = &**msg {
                            if BlockValidator::new().validate(&HashedBlock::from(block)).is_err() {
                                network.misbehaving(&peer, Misbehaviour::InvalidBlock);
                            }
                        }
                        return Ok(vec![]);
                    }
                }
                return self.handle_message(peer, Arc::unwrap_or_clone(msg), network).await;
            }
            Inbound::RequestFailed(failure, _) => self.pipeline.requests.failed(failure, None),
            Inbound::CreditAvailable => {}
        }
        self.send_pending()?;
        Ok(vec![])
    }

    async fn start_sync(
        &mut self,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        // Check if filters already completed (event received before start_sync)
        if self.filters_sync_complete && self.pipeline.is_complete() {
            self.progress.set_state(SyncState::Synced);
            tracing::info!("BlocksManager: already synced (filters complete, no blocks needed)");
            return Ok(vec![]);
        }

        // If in-progress block work survived a disconnect, resume in Syncing so
        // `process_buffered_blocks` can transition to Synced once the pipeline
        // drains. Otherwise wait for BlocksNeeded / FiltersSyncComplete events.
        if !self.pipeline.is_complete() {
            self.set_state(SyncState::Syncing);
            self.pipeline.send_pending()?;
        } else {
            self.set_state(SyncState::WaitForEvents);
        }
        Ok(vec![])
    }

    /// Keep the whole pipeline across a disconnect: dropping it would make
    /// `FiltersManager` re-track the same blocks and leak `pending_blocks` counters.
    fn on_disconnect(&mut self) {
        self.pipeline.requests.reset();
    }

    async fn handle_message(
        &mut self,
        peer: PeerRef,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let NetworkMessage::Block(block) = &*msg else {
            return Ok(vec![]);
        };

        let hashed_block = HashedBlock::from(block);

        if let Err(e) = BlockValidator::new().validate(&hashed_block) {
            tracing::warn!("Invalid block {} from {}: {}", hashed_block.hash(), peer.addr(), e);
            network.misbehaving(&peer, Misbehaviour::InvalidBlock);
            let key = RequestKey::Block(*hashed_block.hash());
            if self.pipeline.wants(hashed_block.hash()) || self.pipeline.requests.id(&key).is_some()
            {
                self.pipeline.requests.prefer_other(key, peer.id());
            }
            self.send_pending()?;
            return Ok(vec![]);
        }

        // Check if this is a block we requested (pipeline handles buffering with height)
        if !self.pipeline.receive_block(&hashed_block) {
            tracing::debug!("Received unrequested block {}", hashed_block.hash());
            return Ok(vec![]);
        }

        // Look up height for storage
        let height = self
            .header_storage
            .read()
            .await
            .get_header_height_by_hash(hashed_block.hash())
            .await?
            .ok_or_else(|| {
                SyncError::InvalidState(format!(
                    "Block {} has no stored header - cannot determine height",
                    hashed_block.hash()
                ))
            })?;

        tracing::debug!("Received block {} at height {}", hashed_block.hash(), height);

        // Persist blocks to speed-up wallet rescans
        self.block_storage.write().await.store_block(height, hashed_block).await?;

        self.progress.add_downloaded(1);

        let events = self.process_buffered_blocks().await?;
        // Taking this block in freed a place in the window: declare the next one.
        self.send_pending()?;
        Ok(events)
    }

    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // React to BlocksNeeded events
        if let SyncEvent::BlocksNeeded {
            blocks,
            scan,
        } = event
        {
            if blocks.is_empty() {
                return Ok(vec![]);
            }

            tracing::debug!("Blocks needed: {} blocks", blocks.len());

            let mut to_download: Vec<(FilterMatchKey, BTreeSet<WalletId>)> = Vec::new();

            let block_storage = self.block_storage.read().await;
            for (key, wallets) in blocks {
                let block = (key.height(), *key.hash());
                if let Some(stall) = self.stalled.get_mut(&block) {
                    if stall.retry_at.is_some() {
                        stall.wallets.extend(wallets);
                        stall.scan = stall.scan.max(*scan);
                    }
                    continue;
                }
                // Check if block is already stored (from previous sync)
                let stored = block_storage.load_block(key.height()).await.unwrap_or_else(|e| {
                    tracing::warn!("Downloading block at height {} again: {}", key.height(), e);
                    None
                });
                if let Some(hashed_block) = stored {
                    if hashed_block.hash() != key.hash() {
                        tracing::warn!(
                            "Stored block hash mismatch at height {}. expected: {}, got: {} ",
                            key.height(),
                            key.hash(),
                            hashed_block.hash(),
                        );
                        return Err(SyncError::Storage(StorageError::Corruption(format!(
                            "Stored block hash mismatch. expected: {:?}, got {}",
                            key,
                            hashed_block.hash()
                        ))));
                    }
                    // Block loaded from storage, add to pipeline for processing
                    self.pipeline.add_from_storage(
                        hashed_block,
                        key.height(),
                        wallets.clone(),
                        *scan,
                    );
                    self.progress.add_from_storage(1);
                    continue;
                }

                // Block not in storage, queue for download with height + wallets
                to_download.push((key.clone(), wallets.clone()));
            }
            drop(block_storage);

            // Queue all blocks that need downloading
            let newly_wanted = self.pipeline.queue(to_download, *scan);
            self.progress.add_requested(newly_wanted as u32);

            if self.state() != SyncState::WaitingForConnections {
                self.progress.set_state(SyncState::Syncing);
                self.pipeline.send_pending()?;
            }

            // Process any blocks we loaded from storage
            return self.process_buffered_blocks().await;
        }

        // React to FiltersSyncComplete - filters are done, no more BlocksNeeded events coming
        if let SyncEvent::FiltersSyncComplete {
            ..
        } = event
        {
            self.filters_sync_complete = true;

            // If pipeline is already empty, transition to Synced now
            if self.pipeline.is_complete()
                && matches!(self.state(), SyncState::Syncing | SyncState::WaitForEvents)
            {
                self.progress.set_state(SyncState::Synced);
                tracing::info!(
                    "Block sync complete, processed {} blocks",
                    self.progress.processed()
                );
            }
        }

        Ok(vec![])
    }

    async fn tick(&mut self, _network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        self.retry_stalled().await?;
        // Refills a place freed with no declaration after it, e.g. by a block taken in
        // whose handling then failed.
        self.send_pending()?;
        self.process_buffered_blocks().await
    }

    fn progress(&self) -> SyncManagerProgress {
        let mut progress = self.progress.clone();
        progress.stalled_height = self.stalled.keys().next().map(|key| key.0);
        SyncManagerProgress::Blocks(progress)
    }

    fn take_chain_sub(&mut self) -> Option<ChainSub> {
        self.chain.take()
    }

    async fn handle_chain_item(
        &mut self,
        item: SubItem,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.on_chain_item(item).await
    }
}
