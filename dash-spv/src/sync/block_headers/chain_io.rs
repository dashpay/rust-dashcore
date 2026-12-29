//! The headers manager's way to the header task (PLAN-r1 §2.2.3, §2.12): its batches go in
//! through the ingress, in order, each with its connection's [`PeerId`]; the task's replies come
//! back here, as the one request and the one misbehaviour choke point.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use super::manager::PinnedAsk;
use dash_chain::PeerId;
use dashcore::network::message_blockdata::GetHeadersMessage;
use tokio::sync::watch;

use crate::bridge::headers::{block_hash_from_base, BridgedHeaders};
use crate::client::chain::{
    Asked, HeaderIngress, HeaderMisbehaviour, HeaderSyncState, IngressReplies, Offered, Refused,
    Round,
};
use crate::error::{SyncError, SyncResult};
use crate::network::{Misbehaviour, NetworkManager, PeerRef};

struct Conn {
    peer: PeerRef,
    in_flight: usize,
    /// A suppressed announcement's `getheaders` sent, until the connection stores a header or goes.
    reasked: bool,
}

/// The header task's ingress, its replies and its published state, as the headers manager uses
/// them.
pub(crate) struct ChainIo {
    pub(super) ingress: HeaderIngress,
    replies: IngressReplies,
    status: watch::Receiver<HeaderSyncState>,
    /// Each connected peer's id, new for each connection: a reconnect is another peer.
    conns: HashMap<PeerId, Conn>,
    /// Batches not handed over yet, in order: none is offered while the ingress keeps one, so
    /// the ingress never drops a batch the pipeline has let go.
    waiting: VecDeque<(PeerId, BridgedHeaders, Option<Round>)>,
    /// Batches handed to the ingress, and the task's replies taken: one for each.
    offered: u64,
    answered: u64,
}

impl ChainIo {
    pub(crate) fn new(
        ingress: HeaderIngress,
        replies: IngressReplies,
        status: watch::Receiver<HeaderSyncState>,
    ) -> Self {
        Self {
            ingress,
            replies,
            status,
            conns: HashMap::new(),
            waiting: VecDeque::new(),
            offered: 0,
            answered: 0,
        }
    }

    /// The published state, copied: no borrow outlives the call.
    pub(super) fn status(&self) -> HeaderSyncState {
        *self.status.borrow()
    }

    /// What a `getheaders` asks now, for its [`Round`].
    pub(super) fn asked(&self) -> Asked {
        self.status().asked()
    }

    pub(super) fn reconcile(&mut self, network: &dyn NetworkManager) {
        self.conns.retain(|id, conn| {
            conn.in_flight != 0 || network.connection_open(&conn.peer) || !self.ingress.forget(*id)
        });
    }

    /// Hands `headers` from `peer` to the task after those waiting, with `round` for the sync
    /// peer's reply.
    pub(super) fn offer(
        &mut self,
        peer: PeerRef,
        headers: BridgedHeaders,
        round: Option<Round>,
    ) -> SyncResult<()> {
        let id = PeerId(peer.conn().0 as i64);
        self.conns
            .entry(id)
            .or_insert(Conn {
                peer,
                in_flight: 0,
                reasked: false,
            })
            .in_flight += 1;
        self.waiting.push_back((id, headers, round));
        self.hand_over()
    }

    fn hand_over(&mut self) -> SyncResult<()> {
        self.ingress.resume().map_err(stopped)?;
        while !self.ingress.holding() {
            let Some((id, headers, round)) = self.waiting.pop_front() else {
                break;
            };
            let offered = self.ingress.batch(id, headers, round);
            if offered.map_err(stopped)? == Offered::Dropped {
                return Err(SyncError::InvalidState("the header ingress dropped a batch".into()));
            }
            self.offered += 1;
        }
        Ok(())
    }

    /// Whether the task has answered every batch: its published state follows them all.
    pub(super) fn settled(&self) -> bool {
        self.waiting.is_empty() && self.answered == self.offered
    }

    /// A peer announced a hash the chain does not hold: published before this returns.
    pub(super) fn unknown_hash(&self) {
        self.ingress.unknown_hash();
    }

    /// Hands over what waits and answers the task's replies: an unconnecting batch's
    /// `getheaders` to its peer, and each misbehaviour reported once.
    pub(super) fn drain(
        &mut self,
        network: &Arc<dyn NetworkManager>,
        pinned: &mut VecDeque<PinnedAsk>,
    ) -> SyncResult<()> {
        self.hand_over()?;
        while let Ok(answer) = self.replies.try_recv() {
            self.answered += 1;
            let conn = self
                .conns
                .get_mut(&answer.peer)
                .ok_or_else(|| SyncError::InvalidState("unmatched header reply".into()))?;
            conn.in_flight -= 1;
            let reply = answer.reply.map_err(|e| SyncError::InvalidState(e.to_string()))?;
            let suppressed =
                !answer.attributable && matches!(reply.refused, Some(Refused::Unconnecting { .. }));
            if let Some(Refused::Unconnecting {
                locator,
            }) = reply.refused.as_ref().filter(|_| answer.attributable || !conn.reasked)
            {
                let locator = locator.iter().map(block_hash_from_base).collect();
                let get = GetHeadersMessage::new(locator, dashcore::BlockHash::all_zeros());
                if !pinned
                    .iter()
                    .any(|pin| pin.id.is_none() && pin.peer == conn.peer && pin.ask == get)
                {
                    pinned.push_back(PinnedAsk::new(conn.peer.clone(), get, false));
                }
            }
            conn.reasked = suppressed || (conn.reasked && !reply.inserted);
            if let Some(m) = reply.misbehaviour {
                report_header_misbehaviour(network, &conn.peer, m);
            }
        }
        Ok(())
    }
}

/// The one misbehaviour choke point (PLAN-r1 §2.2.3, rule 1): every weight is logged, and only
/// weight 100 reports the peer. A lower weight adds to no score (DEC-2536 (5)).
pub(super) fn report_header_misbehaviour(
    network: &Arc<dyn NetworkManager>,
    peer: &PeerRef,
    m: HeaderMisbehaviour,
) {
    tracing::warn!(connection = peer.conn().0, addr = %peer.addr(), "peer misbehaved with headers: {} (weight {})", m.reason, m.weight);
    if m.weight >= 100 {
        network.misbehaving(peer, Misbehaviour::InvalidHeader);
    }
}

fn stopped(e: crate::error::SpvError) -> SyncError {
    SyncError::InvalidState(format!("header task: {e}"))
}
