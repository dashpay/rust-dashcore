use crate::client::chain::{ChainSub, SubError, SubItem};
use crate::error::SyncResult;
#[cfg(test)]
use crate::network::{ledger::AttemptId, Tag};
use crate::network::{
    FailReason, Inbound, InboundMessage, MessageType, Misbehaviour, NetworkManager, PeerId,
    PeerRef, RequestKey, SubCap, Subscription, CFILTERS_RESP_BYTES,
};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::requests::initial_requests;
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    FiltersManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use key_wallet_manager::WalletInterface;
use std::sync::Arc;

impl<H, FH, F, W> FiltersManager<H, FH, F, W>
where
    H: BlockHeaderStorage,
    FH: FilterHeaderStorage,
    F: FilterStorage,
    W: WalletInterface + 'static,
{
    async fn store_match_and_report(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let stored = self.store_and_match_batches().await;
        for peer in std::mem::take(&mut self.refuted) {
            self.incomplete_reply(peer, network).await;
        }
        stored
    }

    /// Handles the filter `msg` as an answer to the live request of its range, if there is one.
    #[cfg(test)]
    pub(super) async fn answer(
        &mut self,
        peer: PeerRef,
        msg: NetworkMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let NetworkMessage::CFilter(cfilter) = &msg else {
            panic!("not a filter: {msg:?}");
        };
        let hash = cfilter.block_hash;
        let height = match self.filter_pipeline.requested_height(&hash) {
            Some(height) => Some(height),
            None => self.header_storage.read().await.get_header_height_by_hash(&hash).await?,
        };
        let request = height.and_then(|height| {
            let member = RequestKey::CFilters(self.filter_pipeline.find_batch_for_height(height)?);
            Some(Tag {
                id: self.requests.id(&member)?,
                attempt: AttemptId(0),
                last: self.filter_pipeline.is_stop(&member, hash),
                late: false,
                member,
            })
        });
        let ended = request.as_ref().filter(|tag| tag.last).map(|tag| tag.id);
        let item = Inbound::Message {
            peer,
            msg: Arc::new(msg.into()),
            request,
        };
        let events = self.handle_capped(item, network).await;
        // The ledger behind `network` has not seen the answer.
        if let Some(id) = ended {
            network.cancel(id);
        }
        events
    }
}

#[async_trait]
impl<
        H: BlockHeaderStorage,
        FH: FilterHeaderStorage,
        F: FilterStorage,
        W: WalletInterface + 'static,
    > SyncManager for FiltersManager<H, FH, F, W>
{
    fn identifier(&self) -> ManagerIdentifier {
        ManagerIdentifier::Filter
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
        &[MessageType::CFilter]
    }

    /// Keep all batch state across a disconnect: a re-scan after reconnect would
    /// re-track the same block hashes and leak `pending_blocks` counters.
    fn on_disconnect(&mut self) {
        self.requests.reset();
    }

    async fn subscription(&mut self, network: &Arc<dyn NetworkManager>) -> Option<Subscription> {
        let cap = SubCap::for_kind(MessageType::CFilter);
        // Ranges above this flow bound wait in height order for a credit.
        assert!(cap.requests.get() >= initial_requests(CFILTERS_RESP_BYTES));
        Some(self.requests.subscribe(network, self.wanted_message_types(), cap).await)
    }

    async fn start_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;
        if self.stopped() {
            return Ok(vec![]);
        }

        // Resume in-progress work preserved across a disconnect cycle.
        // `on_disconnect` keeps `active_batches`, the block-match tracker, and
        // any pending verified batches; calling `start_download` here would
        // insert a fresh batch at `scan_start` and clobber the existing one,
        // leaking its `pending_blocks` counter forever.
        //
        // The condition is `is_idle()` — the whole invariant `start_download`
        // asserts — and not `active_batches` alone. They are not the same
        // question: a disconnect cancels requests but keeps their ranges
        // wanted, and a batch that finished
        // downloading leaves `active_batches` while its verified output waits
        // in `pending_batches` and its blocks wait in the tracker. Any of those
        // three outlasting the last active batch used to fall through to
        // `start_download` and trip its `debug_assert!(is_idle())` — an abort
        // in any build with debug assertions on.
        //
        // Resuming is safe for all of them: this path sets `Syncing`, and
        // `tick` in that state runs `send_pending`, `store_and_match_batches`
        // and `try_process_batch` unconditionally. `send_pending` is a no-op
        // when the pipeline has nothing queued.
        if !self.is_idle() {
            self.filter_pipeline.send_pending(&mut self.requests, &self.header_storage).await?;
            self.set_state(SyncState::Syncing);
            return Ok(vec![]);
        }

        // Check if there are already stored filters we need to process
        // This handles restart where filters are persisted but wallet state isn't
        let stored_filters_tip = self.filter_storage.read().await.filter_tip_height().await?;

        if stored_filters_tip > self.progress.committed_height() {
            tracing::info!(
                "FiltersManager: wallet at height {}, stored filters at {} - starting rescan of stored filters",
                self.progress.committed_height(),
                stored_filters_tip
            );
            // Set filter header tip to stored filters tip - we only scan what's already stored
            self.progress.update_filter_header_tip_height(stored_filters_tip);
            let mut events = vec![SyncEvent::SyncStart {
                identifier: self.identifier(),
            }];
            events.extend(self.start_download(network).await?);
            return Ok(events);
        }

        // Already at or beyond stored filters tip - delegate to start_download,
        // whose early-return path anchors the store and processing cursors at
        // the frontier and parks the idle pipeline there. Unlike the branch
        // above this must not emit a SyncStart.
        if stored_filters_tip > 0 && stored_filters_tip == self.progress.committed_height() {
            self.progress.update_filter_header_tip_height(stored_filters_tip);
            return self.start_download(network).await;
        }

        // No stored filters to process - wait for FilterHeadersSyncComplete events
        self.set_state(SyncState::WaitForEvents);
        Ok(vec![])
    }

    async fn handle_message(
        &mut self,
        peer: PeerRef,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.handle_capped(
            Inbound::Message {
                peer,
                msg: Arc::new(msg),
                request: None,
            },
            network,
        )
        .await
    }

    async fn incomplete_reply(&mut self, peer: PeerId, network: &Arc<dyn NetworkManager>) {
        let refs = network.connected_peer_refs().await;
        if let Some(sender) = refs.iter().find(|p| p.id() == peer) {
            network.misbehaving(sender, Misbehaviour::InvalidCfilter);
        }
    }

    async fn handle_capped(
        &mut self,
        item: Inbound,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let (peer, msg, tag) = match item {
            Inbound::Message {
                peer,
                msg,
                request,
            } => (peer, msg, request),
            control => {
                if let Inbound::RequestFailed(failure, peer) = control {
                    let avoid = peer.filter(|_| failure.last == FailReason::Incomplete);
                    self.requests.failed(failure, avoid);
                }

                if !self.stopped() && self.state() != SyncState::WaitingForConnections {
                    self.filter_pipeline
                        .send_pending(&mut self.requests, &self.header_storage)
                        .await?;
                }
                return Ok(vec![]);
            }
        };

        if self.stopped() {
            return Ok(vec![]);
        }
        let NetworkMessage::CFilter(cfilter) = &**msg else {
            return Ok(vec![]);
        };
        let Some(tag) = tag else {
            // Any peer can send these at its own pace, and an honest one does when a reorg or a
            // resend has ended its request meanwhile.
            tracing::debug!(
                block_hash = %cfilter.block_hash,
                peer = %peer.addr(),
                "Received CFilter that answers no request, dropping it"
            );
            return Ok(vec![]);
        };
        if !tag.late && self.requests.id(&tag.member) != Some(tag.id) {
            network.request_answered(tag.id);
            return Ok(vec![]);
        }
        if tag.last {
            self.requests.received(&tag, network.as_ref());
        }

        // Find height for this filter: the batch that asked for it knows it until the filter is
        // buffered (D37); one buffered from an earlier send of the batch is looked up. A late one
        // replaces nothing.
        let height = match self.filter_pipeline.requested_height(&cfilter.block_hash) {
            Some(h) => Some(h),
            None if tag.late => return Ok(vec![]),
            None => {
                match self
                    .header_storage
                    .read()
                    .await
                    .get_header_height_by_hash(&cfilter.block_hash)
                    .await
                {
                    Ok(height) => height,
                    Err(error) => {
                        self.requests.cancel_live(&tag.member);
                        self.requests.retry_after_failure(tag.member, None);
                        return Err(error.into());
                    }
                }
            }
        };

        let wanted = height.and_then(|h| Some((h, self.filter_pipeline.find_batch_for_height(h)?)));
        let Some((height, start)) =
            wanted.filter(|(_, start)| RequestKey::CFilters(*start) == tag.member)
        else {
            if !tag.late {
                self.requests.cancel_live(&tag.member);
                self.requests.retry_after_failure(tag.member, Some(peer.id()));
            }
            return Ok(vec![]);
        };
        if !tag.last && !tag.late && self.filter_pipeline.is_stop(&tag.member, cfilter.block_hash) {
            return Ok(vec![]);
        }

        self.senders.entry(start).or_default().insert(cfilter.block_hash, peer.id());
        // Buffer filter in pipeline
        let batch_completed =
            self.filter_pipeline.receive_with_data(height, cfilter.block_hash, &cfilter.filter);

        if let Some(start) = batch_completed {
            self.requests.cancel_live(&RequestKey::CFilters(start));
        } else if tag.last {
            self.requests.retry_after_failure(tag.member, Some(peer.id()));
        }

        // No `send_pending` here: re-declaring per `cfilter` would re-scan every
        // wanted batch on the hot path; the tick picks up newly-available batches.

        self.store_match_and_report(network).await
    }

    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if self.stopped() {
            return Ok(vec![]);
        }
        match event {
            SyncEvent::FilterHeadersSyncComplete {
                tip_height,
            }
            | SyncEvent::FilterHeadersStored {
                tip_height,
                ..
            } => {
                return self.take_filter_header_tip(*tip_height, network).await;
            }

            // React to BlockProcessed events from the BlocksManager
            SyncEvent::BlockProcessed {
                block_hash,
                height,
                wallets,
                new_scripts,
                scan,
                ..
            } => {
                // Record per-wallet processing so a future scan can give a
                // late-added wallet its own pass at this block via the
                // `tracker.track` residual.
                let (pass, tracked) = if *scan < self.scan {
                    (self.tracker.record_processed(*height, *block_hash, &[].into()), None)
                } else {
                    self.tracker.report_pass(*height, *block_hash, wallets)
                };
                if let Some((_, batch_start)) = tracked {
                    if let Some(batch) = self.active_batches.get_mut(&batch_start) {
                        batch.decrement_pending_blocks();
                        tracing::debug!(
                            "Block {} at height {} processed, batch {} has {} blocks remaining",
                            block_hash,
                            height,
                            batch_start,
                            batch.pending_blocks()
                        );
                    }
                }
                let mut events = self.defer_new_scripts(new_scripts, pass).await?;
                if tracked.is_some() {
                    events.extend(self.try_process_batch().await?);
                }
                return Ok(events);
            }

            _ => {}
        }

        Ok(vec![])
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        if self.stopped() {
            self.requests.reset();
            return Ok(vec![]);
        }
        if let Some(events) = self.rewind_pending_cut(network).await? {
            return Ok(events);
        }
        self.place_added(None).await?;
        // Detect a wallet that was added behind our scan progress and rescan
        // from its `synced_height`. Reset committed_height to the lowest
        // synced_height across the stale wallets only, so already-synced
        // wallets are not re-scanned from scratch.
        if matches!(self.state(), SyncState::Syncing | SyncState::Synced | SyncState::WaitForEvents)
        {
            let committed = self.progress.committed_height();
            let wallet_read = self.wallet.read().await;
            let mut behind = wallet_read.wallets_behind(committed);
            behind.retain(|id| !self.unplaced.as_ref().is_some_and(|u| u.1.contains(id)));
            behind.retain(|id| self.known(&wallet_read, id));
            let stale_min_synced =
                behind.iter().map(|id| wallet_read.wallet_synced_height(id)).min();
            let birth_height = wallet_read.earliest_required_height().await;
            drop(wallet_read);
            if let Some(stale_min_synced) = stale_min_synced {
                // Where a restart would actually resume: `start_download` floors the
                // scan at the wallets' birth heights and at the stored headers' start.
                let scan_floor = birth_height
                    .max(self.header_storage.read().await.get_start_height().await.unwrap_or(0));
                let restart_at = stale_min_synced.saturating_add(1).max(scan_floor);
                // Restart only if that reaches below the committed frontier. Comparing
                // the raw `synced_height` instead would fire on every tick for a wallet
                // that reports 0 yet needs nothing below the floor, wiping the in-flight
                // filter batches before any can complete.
                if restart_at <= committed {
                    tracing::info!(
                        "Wallet synced_height {} fell below filter committed_height {}, restarting scan at {}",
                        stale_min_synced,
                        committed,
                        restart_at
                    );
                    self.reset_for_rescan();
                    self.progress.update_committed_height(stale_min_synced);
                    return self.start_download(network).await;
                }
            }
        }

        // Once synced, a stored filter-header tip no event brought (lagged bus, failed handling).
        let mut events = Vec::new();
        if self.state() == SyncState::Synced {
            if let Some(tip) = self.untaken_filter_header_tip().await? {
                events = self.take_filter_header_tip(tip, network).await?;
            }
        }

        // Run tick when Syncing OR when Synced with pending work (new blocks arriving)
        let has_pending_work = !self.active_batches.is_empty();
        let should_tick = match self.state() {
            SyncState::Syncing => true,
            SyncState::Synced => has_pending_work,
            _ => false,
        };
        if !should_tick {
            return Ok(events);
        }

        // Send pending requests (decoupled from processing)
        self.filter_pipeline.send_pending(&mut self.requests, &self.header_storage).await?;

        events.extend(self.rescan_next_deferred().await?);

        // Store completed batches and do speculative matching
        events.extend(self.store_match_and_report(network).await?);

        // Try to process blocks in current batch
        events.extend(self.try_process_batch().await?);

        Ok(events)
    }

    fn progress(&self) -> SyncManagerProgress {
        SyncManagerProgress::Filters(self.progress.clone())
    }

    fn take_chain_sub(&mut self) -> Option<ChainSub> {
        self.chain.take()
    }

    /// Trips the latch: the pin stops moving, so held commits would wait for ever.
    fn chain_input_failed(&mut self, error: SubError) {
        self.fail_stop(format!("{} chain input failed: {error}", self.identifier()));
    }

    async fn handle_chain_item(
        &mut self,
        item: SubItem,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.on_chain_item(item, network).await
    }
}
