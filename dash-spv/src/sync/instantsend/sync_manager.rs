use crate::client::chain::{LockInput, LockSeam, LockWake, OwnerLink, OwnerLinkRx, OwnerSeam};
use crate::error::SyncResult;
use crate::network::PeerRef;
use crate::network::{InboundMessage, MessageType, NetworkManager};
use crate::sync::{
    InstantSendManager, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState,
};
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use std::sync::Arc;
use std::time::Instant;

#[async_trait]
impl SyncManager for InstantSendManager {
    fn identifier(&self) -> ManagerIdentifier {
        ManagerIdentifier::InstantSend
    }

    fn state(&self) -> SyncState {
        self.progress.state()
    }

    fn set_state(&mut self, state: SyncState) {
        self.progress.set_state(state);
    }

    fn wanted_message_types(&self) -> &'static [MessageType] {
        &[MessageType::IsDLock, MessageType::Inv]
    }

    fn on_disconnect(&mut self) {
        // Drop unvalidated cache entries with no retry entry, so a lock re-announced after
        // reconnect is checked again; retry entries survive.
        self.clear_unvalidated_on_disconnect();
    }

    async fn handle_message(
        &mut self,
        peer: PeerRef,
        msg: InboundMessage,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match &*msg {
            NetworkMessage::ISLock(instantlock) => {
                self.instantlock_by_seam(instantlock, msg.sender()).await
            }
            NetworkMessage::Inv(inv) => {
                // Check for InstantSendLock inventory items
                let islocks_to_request: Vec<Inventory> = inv
                    .iter()
                    .filter(|item| matches!(item, Inventory::InstantSendLock(_)))
                    .cloned()
                    .collect();

                if !islocks_to_request.is_empty() {
                    tracing::info!(
                        "Received {} InstantSendLock announcements, requesting via getdata",
                        islocks_to_request.len()
                    );
                    network.send_to(&peer, NetworkMessage::GetData(islocks_to_request)).await;
                }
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
        // Drop buffered events that arrive between `stop_sync` and the next
        // `start_sync`; `MasternodesManager` re-emits `MasternodeStateUpdated` once the owner
        // reads synced after reconnect.
        if self.state() == SyncState::WaitingForConnections {
            return Ok(vec![]);
        }

        // Transition to Synced when no pending validations after masternode sync.
        if let SyncEvent::MasternodeStateUpdated {
            ..
        } = event
        {
            self.transition_synced_if_idle();
        }

        Ok(vec![])
    }

    async fn tick(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<Vec<SyncEvent>> {
        self.tick_at(Instant::now(), network).await
    }

    fn progress(&self) -> SyncManagerProgress {
        SyncManagerProgress::InstantSend(self.progress.clone())
    }

    fn take_lock_link(&mut self) -> Option<OwnerLinkRx> {
        self.seam.take_link()
    }

    fn bind_lock_owner(&mut self, link: &OwnerLink, _: &Arc<dyn NetworkManager>) {
        self.seam = LockSeam::Owner(OwnerSeam::new(&link.handle, link.probe.clone()));
    }

    fn take_lock_input(&mut self) -> Option<LockInput> {
        self.owner_lock_input()
    }

    fn lock_retry_from(&self) -> Option<u64> {
        self.owner_retry_from()
    }

    async fn handle_lock_wake(
        &mut self,
        wake: LockWake,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.lock_wake(wake).await
    }
}

impl InstantSendManager {
    /// `tick` with the current time injected, so tests can drive TTL expiry with
    /// a future instant instead of back-dating `first_seen` (an `Instant` cannot
    /// portably be back-dated by subtraction — `PendingInstantLock::is_expired`
    /// explains why). The trait `tick` passes `Instant::now()`.
    pub(super) async fn tick_at(
        &mut self,
        now: Instant,
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Prune old entries periodically
        self.prune_old_entries();

        // Whether there was work to resolve at the start of this tick. Guards the
        // synced-state transition below so a freshly created manager sitting idle
        // in `WaitForEvents` isn't marked `Synced` without ever having done work.
        let had_pending = !self.pending_instantlocks.is_empty();

        // Expire pending locks that have outlived their TTL, on every tick.
        self.expire_pending(now);

        // If this tick started with pending work that has now fully drained by expiry, mirror
        // `handle_sync_event` and resolve the manager's state — otherwise a final lock resolved
        // by tick rather than a `MasternodeStateUpdated` event would leave it stuck in `Syncing`.
        if had_pending {
            self.transition_synced_if_idle();
        }

        Ok(vec![])
    }
}
