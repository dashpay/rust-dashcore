use crate::error::SyncResult;
use crate::network::{InboundMessage, MessageType, NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::filters::manager::ASK_AGAIN_AFTER;
use crate::sync::filters::util::get_prev_filter_header;
use crate::sync::sync_manager::ensure_not_started;
use crate::sync::{
    FiltersManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use crate::validation::{FilterValidationInput, FilterValidator, Validator};
use async_trait::async_trait;
use dashcore::bip158::BlockFilter;
use dashcore::network::message::NetworkMessage;
use key_wallet_manager::WalletInterface;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Instant;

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
    fn on_disconnect(&mut self) {}

    async fn start_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        ensure_not_started(self.state(), self.identifier())?;

        // Resume in-progress work preserved across a disconnect cycle.
        // `on_disconnect` keeps `active_batches`, the block-match tracker, and
        // any pending verified batches; calling `start_download` here would
        // insert a fresh batch at `scan_start` and clobber the existing one,
        // leaking its `pending_blocks` counter forever.
        //
        // The condition is `is_idle()` — the whole invariant `start_download`
        // asserts — and not `active_batches` alone. They are not the same
        // question: `on_disconnect` calls `requeue_in_flight`, which moves the
        // pipeline's in-flight slots to *pending*, and a batch that finished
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
            self.filter_pipeline.send_pending(network, &*self.header_storage.read().await).await?;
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
        peer: SocketAddr,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let NetworkMessage::CFilter(cfilter) = &*msg else {
            return Ok(vec![]);
        };

        // Ends the reply to a batch requested before the last rescan.
        if self.filter_pipeline.finish_draining(&cfilter.block_hash) {
            network.release_request(RequestKey::CFilters(cfilter.block_hash)).await;
        }

        // Find height for this filter
        let height =
            self.filter_pipeline.resolve_height(&cfilter.block_hash, &self.header_storage).await;
        if !matches!(height, Ok(Some(_))) {
            // This may be the last filter of its batch, which the pipeline will never see.
            network.release_request(RequestKey::CFilters(cfilter.block_hash)).await;
            self.filter_pipeline.forget_stop(&cfilter.block_hash);
        }

        let Some(h) = height? else {
            tracing::warn!(
                block_hash = %cfilter.block_hash,
                peer = %peer,
                "Received CFilter for unknown block hash, dropping it"
            );
            return Ok(vec![]);
        };

        // A filter that does not hash to its stored header can only come from its sender.
        let filter_header_storage = self.filter_header_storage.read().await;
        let Some(expected_header) = filter_header_storage.get_filter_header(h).await? else {
            // No batch wants a filter above the stored filter headers.
            return Ok(vec![]);
        };
        let prev_filter_header = get_prev_filter_header(&*filter_header_storage, h).await?;
        drop(filter_header_storage);
        let input = FilterValidationInput {
            height: h,
            filter: &BlockFilter::new(&cfilter.filter),
            prev_filter_header,
            expected_header,
        };
        if let Err(e) = FilterValidator::new().validate(input) {
            tracing::warn!("Invalid filter from {}: {}", peer, e);
            network.ban_peer(peer).await;
            // This may be the last filter of its batch, which then is requested again.
            network.release_request(RequestKey::CFilters(cfilter.block_hash)).await;
            self.filter_pipeline.forget_stop(&cfilter.block_hash);
            return Ok(vec![]);
        }

        // Buffer filter in pipeline
        let request_over =
            self.filter_pipeline.receive_with_data(h, cfilter.block_hash, &cfilter.filter);

        // One `getcfilters` is answered only once its whole batch has arrived, so
        // individual `cfilter`s are never answered on their own.
        if let Some(stop_hash) = request_over {
            network.release_request(RequestKey::CFilters(stop_hash)).await;
        }

        // No `send_pending` here: re-declaring per `cfilter` would re-scan every
        // wanted batch on the hot path; the tick picks up newly-available batches.

        Ok(self.store_and_match_batches().await?)
    }

    async fn handle_sync_event(
        &mut self,
        event: &SyncEvent,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match event {
            SyncEvent::FilterHeadersSyncComplete {
                tip_height,
            } => {
                return self.handle_new_filter_headers(*tip_height, network).await;
            }

            SyncEvent::FilterHeadersStored {
                tip_height,
                ..
            } => {
                return self.handle_new_filter_headers(*tip_height, network).await;
            }

            // React to BlockProcessed events from the BlocksManager
            SyncEvent::BlockProcessed {
                block_hash,
                height,
                wallets,
                new_scripts,
                ..
            } => {
                // Record per-wallet processing so a future scan can give a
                // late-added wallet its own pass at this block via the
                // `tracker.track` residual.
                let (pass, tracked) = self.tracker.report_pass(*height, *block_hash, wallets);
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
                if let Some(since) = &mut self.restart_waits_since {
                    *since = Instant::now();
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
        // Detect a wallet that was added behind our scan progress and rescan
        // from its `synced_height`. Reset committed_height to the lowest
        // synced_height across the stale wallets only, so already-synced
        // wallets are not re-scanned from scratch.
        if matches!(self.state(), SyncState::Syncing | SyncState::Synced | SyncState::WaitForEvents)
        {
            let waits_since = self.restart_waits_since.take();
            let committed = self.progress.committed_height();
            let wallet_read = self.wallet.read().await;
            let behind = wallet_read.wallets_behind(committed);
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
                    // A late report for a block of this scan would end a wait of the next one.
                    if self.tracker.has_in_flight() {
                        let mut events = vec![];
                        let since = match waits_since {
                            Some(since) if since.elapsed() < ASK_AGAIN_AFTER => since,
                            Some(_) => {
                                // A read error can lose a request or a report. The next scan looks
                                // for the scripts of a lost report too.
                                tracing::warn!("Asking again for the requested blocks");
                                events.push(SyncEvent::BlocksNeeded {
                                    blocks: self.tracker.in_flight(),
                                });
                                Instant::now()
                            }
                            None => {
                                tracing::info!(
                                    "Restarting the scan at {} once the requested blocks are applied",
                                    restart_at
                                );
                                // These batches must certify no wallet: one that is removed and
                                // added again during the wait lacks the blocks that were applied
                                // before.
                                for batch in self.active_batches.values_mut() {
                                    batch.set_scanned_wallets(BTreeMap::new());
                                }
                                Instant::now()
                            }
                        };
                        self.restart_waits_since = Some(since);
                        return Ok(events);
                    }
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

        // Run tick when Syncing OR when Synced with pending work (new blocks arriving)
        let has_pending_work = !self.active_batches.is_empty();
        let should_tick = match self.state() {
            SyncState::Syncing => true,
            SyncState::Synced => has_pending_work,
            _ => false,
        };
        if !should_tick {
            return Ok(vec![]);
        }

        // Send pending requests (decoupled from processing)
        let header_storage = self.header_storage.read().await;
        self.filter_pipeline.send_pending(network, &*header_storage).await?;
        drop(header_storage);

        let mut events = self.rescan_next_deferred().await?;

        // Store completed batches and do speculative matching
        events.extend(self.store_and_match_batches().await?);

        // Try to process blocks in current batch
        events.extend(self.try_process_batch().await?);

        Ok(events)
    }

    fn progress(&self) -> SyncManagerProgress {
        SyncManagerProgress::Filters(self.progress.clone())
    }
}
