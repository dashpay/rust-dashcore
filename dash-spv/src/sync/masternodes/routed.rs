//! The masternodes manager on a chain with masternodes on: dash-mnlist's driver and owner make
//! every request, and the manager routes their replies and reports their progress.

use dash_consensus::primitives::{P2pMnListDiff, P2pQrInfo};
use dash_mnlist::QuorumState;
use dashcore::network::message::NetworkMessage;

use crate::bridge::messages::{mnlistdiff_to_base, qrinfo_to_base};
use crate::client::anchor::Phase;
use crate::client::chain::{MnPayload, MnReply};
use crate::client::mn_status::MnStatus;
use crate::network::InboundMessage;
use crate::sync::{MasternodesManager, SyncEvent, SyncManager, SyncState};

impl MasternodesManager {
    /// Sends an `mnlistdiff` or `qrinfo` from its sender to the driver until Established, then to
    /// the owner. One that does not bridge, or has no sender, is dropped.
    pub(super) async fn route_reply(&mut self, msg: &InboundMessage) {
        let Some(route) = &self.route else {
            return;
        };
        let payload = match &**msg {
            NetworkMessage::MnListDiff(diff) => mnlistdiff_to_base(diff)
                .map_err(|e| e.to_string())
                .and_then(|d| P2pMnListDiff::new(d).map_err(|e| e.to_string()))
                .map(|d| MnPayload::Diff(Box::new(d))),
            NetworkMessage::QRInfo(info) => qrinfo_to_base(info)
                .map_err(|e| e.to_string())
                .and_then(|q| P2pQrInfo::new(q).map_err(|e| e.to_string()))
                .map(|q| MnPayload::QrInfo(Box::new(q))),
            _ => return,
        };
        let payload = match payload {
            Ok(payload) => payload,
            Err(e) => {
                tracing::debug!("a {} reply does not bridge: {e}", msg.cmd());
                return;
            }
        };
        match &payload {
            MnPayload::Diff(_) => self.progress.add_diffs_processed(1),
            _ => self.progress.add_qr_infos_requested(1),
        }
        if let Some(reply) = MnReply::from_inbound(msg, payload) {
            route.reply(reply).await;
        }
    }

    /// The progress of the driver's phase and the owner's status, at the owner's list's height:
    /// `Synced` once the owner is linked, running and has caught up, and while it runs after.
    /// `MasternodeStateUpdated` when it becomes `Synced`, and whenever its list moves after.
    pub(super) fn route_tick(&mut self) -> Vec<SyncEvent> {
        let Some(route) = &self.route else {
            return vec![];
        };
        if self.state() == SyncState::WaitingForConnections {
            return vec![];
        }
        let established = matches!(*route.phase.borrow(), Phase::Established);
        let status = route.owner().map(|owner| owner.handle.status.borrow().clone());
        #[cfg(test)]
        if let Some(s) = status.as_ref().filter(|s| s.snapshot.list.is_none()) {
            route.owed_read(s.owed);
        }
        self.report(established, status.as_ref())
    }

    fn report(&mut self, established: bool, status: Option<&MnStatus>) -> Vec<SyncEvent> {
        let synced = synced(established, status, self.state() == SyncState::Synced);
        let list = status
            .and_then(|s| s.snapshot.list.as_ref().map(|list| (list.height, list.block_hash)));
        if let Some((height, _)) = list.filter(|(h, _)| *h != self.progress.current_height()) {
            self.progress.update_current_height(height);
        }
        let state = if synced {
            SyncState::Synced
        } else {
            SyncState::Syncing
        };
        let became = state != self.state();
        if became {
            self.set_state(state);
        }
        if !synced || (!became && list == self.listed) {
            return vec![];
        }
        self.listed = list;
        vec![SyncEvent::MasternodeStateUpdated {
            height: list.map_or(0, |(height, _)| height),
        }]
    }
}

/// Whether the masternodes read `Synced`: the driver established and the owner running, and the
/// owner caught up, or `was` `Synced` already.
fn synced(established: bool, status: Option<&MnStatus>, was: bool) -> bool {
    established && status.is_some_and(|s| !s.stopped && (was || caught_up(s)))
}

/// Whether the owner holds what its tip needs: its list is the tip's and no quorum in it waits on
/// a requested input. With no list, only once it owes nothing: its tip is below the first queried
/// height, or every request it made was answered.
pub(crate) fn caught_up(status: &MnStatus) -> bool {
    let Some(list) = &status.snapshot.list else {
        return status.owed == 0;
    };
    status.snapshot.tip.is_some_and(|tip| tip.hash == list.block_hash)
        && !list.quorums.iter().any(|(_, state)| matches!(state, Some(QuorumState::Pending(_))))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::SystemTime;

    use dash_mnlist::{CaptureRig, MnSnapshot, QuorumState, RequestKey};
    use dash_primitives::BlockHash;
    use dashcore::Network;

    use super::{caught_up, synced};
    use crate::client::anchor::Phase;
    use crate::client::mn_status::MnStatus;
    use crate::error::MasternodeListNotCurrentError;
    use crate::network::NetworkManager;
    use crate::storage::{DiskStorageManager, StorageManager as _};
    use crate::sync::{
        BlockHeadersProgress, MasternodesManager, SyncEvent, SyncManager as _, SyncProgress,
        SyncState,
    };
    use crate::test_utils::MockNetworkManager;

    /// A captured list at its own tip, every quorum in it settled, and the snapshot of the same
    /// list with the tip one block above it.
    fn at_tip() -> (MnSnapshot, MnSnapshot) {
        let mut rig = CaptureRig::testnet(1_574_496);
        rig.chain.set_tip(1_574_496);
        let CaptureRig {
            engine,
            chain,
            config,
        } = &mut rig;
        engine.tip_changed(chain, config).expect("the rig's chain reads");
        let mut snapshot = (*rig.engine.snapshot()).clone();
        let list = snapshot.list.as_mut().expect("a list");
        assert!(!list.quorums.is_empty(), "the capture's list has quorums");
        for (_, state) in &mut list.quorums {
            *state = Some(QuorumState::Skipped);
        }
        assert_eq!(snapshot.tip.map(|t| t.hash), Some(list.block_hash));
        let mut behind = snapshot.clone();
        if let Some(tip) = behind.tip.as_mut() {
            tip.height += 1;
            tip.hash = rig.chain.hash(tip.height);
        }
        (snapshot, behind)
    }

    fn status(snapshot: MnSnapshot, owed: usize, stopped: bool) -> MnStatus {
        MnStatus {
            gen: 1,
            tip_seq: 1,
            snapshot: Arc::new(snapshot),
            lookup_waits: 0,
            max_lookup_waits: 5,
            phase: Phase::Established,
            stopped,
            owed,
        }
    }

    #[test]
    fn caught_up_needs_the_list_at_the_tip_with_no_pending_quorum() {
        let (tip, behind) = at_tip();
        let mut pending = tip.clone();
        let list = pending.list.as_mut().unwrap();
        list.quorums[0].1 = Some(QuorumState::Pending(RequestKey::MnListDiff(list.block_hash)));
        let mut no_tip = tip.clone();
        no_tip.tip = None;
        let no_list = MnSnapshot {
            list: None,
            ..tip.clone()
        };
        for (what, snapshot, owed, expected) in [
            ("at its tip", tip.clone(), 0, true),
            ("at its tip, a request owed", tip, 3, true),
            ("behind the tip", behind, 0, false),
            ("a quorum pending", pending, 0, false),
            ("no tip", no_tip, 0, false),
            ("no list, nothing owed", no_list.clone(), 0, true),
            ("no list, a request owed", no_list, 1, false),
        ] {
            assert_eq!(caught_up(&status(snapshot, owed, false)), expected, "{what}");
        }
    }

    #[test]
    fn synced_once_caught_up_while_established_and_running() {
        let (tip, _) = at_tip();
        let no_list = MnSnapshot {
            list: None,
            ..tip.clone()
        };
        let owing = status(no_list, 1, false);
        let caught = status(tip.clone(), 0, false);
        let stopped = status(tip, 0, true);
        for (what, established, status, was, expected) in [
            ("caught up", true, Some(&caught), false, true),
            ("not caught up", true, Some(&owing), false, false),
            ("stays Synced while running", true, Some(&owing), true, true),
            ("back to Syncing once stopped", true, Some(&stopped), true, false),
            ("no owner linked", true, None, true, false),
            ("not established", false, Some(&caught), true, false),
        ] {
            assert_eq!(synced(established, status, was), expected, "{what}");
        }
    }
    /// The headers go on by three blocks and the owner's list does not: the list is not current
    /// until it has followed.
    #[tokio::test]
    async fn a_list_that_stays_behind_the_headers_is_not_current() {
        let (tip, _) = at_tip();
        let height = tip.list.as_ref().unwrap().height;
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = MasternodesManager::new(&*storage.block_headers()).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let check = |manager: &MasternodesManager, header_tip| {
            let mut headers = BlockHeadersProgress::default();
            headers.set_state(SyncState::Synced);
            headers.update_tip_height(header_tip);
            let mut progress = SyncProgress::default();
            progress.update_headers(headers);
            progress.update_masternodes(manager.progress.clone());
            progress.check_masternode_list(Network::Regtest, SystemTime::now())
        };
        manager.report(true, Some(&status(tip.clone(), 0, false)));
        assert_eq!(check(&manager, height), Ok(()));

        let stored = SyncEvent::BlockHeadersStored {
            tip_height: height + 3,
        };
        manager.handle_sync_event(&stored, &network).await.unwrap();
        manager.report(true, Some(&status(tip.clone(), 1, false)));
        let behind = MasternodeListNotCurrentError::BehindTip {
            list_height: height,
            header_tip: height + 3,
        };
        // The headers manager may tell its new tip later.
        for header_tip in [height, height + 3] {
            assert_eq!(check(&manager, header_tip), Err(behind));
        }

        let mut followed = tip;
        let list = followed.list.as_mut().unwrap();
        (list.height, list.block_hash) = (height + 3, BlockHash::from([3; 32]));
        manager.report(true, Some(&status(followed, 0, false)));
        assert_eq!(check(&manager, height + 3), Ok(()));
    }
}
