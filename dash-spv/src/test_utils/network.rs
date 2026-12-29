//! In-memory [`NetworkManager`] for unit tests: records sends, injects inbound
//! messages and peer events.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use crate::network::TokioClock;
use async_trait::async_trait;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::BlockHash;
use tokio::sync::{broadcast, Mutex, RwLock};

use crate::network::ledger::{untracked_refuses, RequestLedger};
use crate::network::{
    CappedHub, InboundMessage, MessageType, Misbehaviour, NetworkEvent, NetworkManager, PeerRef,
    RequestId, SubCap, Subscription, LOCAL_QUEUE_LEN,
};

pub fn test_socket_address(id: u8) -> SocketAddr {
    use std::net::{IpAddr, Ipv4Addr};
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40000 + id as u16)
}

/// Returns a `getdata` for the block `hash`.
pub fn get_block(hash: BlockHash) -> NetworkMessage {
    NetworkMessage::GetData(vec![Inventory::Block(hash)])
}

pub struct MockNetworkManager {
    sent: Arc<parking_lot::Mutex<Vec<NetworkMessage>>>,
    sent_to: Arc<parking_lot::Mutex<Vec<(SocketAddr, NetworkMessage)>>>,
    broadcasts: Mutex<Vec<NetworkMessage>>,
    misbehaved: parking_lot::Mutex<Vec<(PeerRef, Misbehaviour)>>,
    sent_on: Arc<parking_lot::Mutex<Vec<(PeerRef, NetworkMessage)>>>,
    open: Arc<parking_lot::Mutex<Vec<PeerRef>>>,
    next_connection: AtomicU64,
    /// Capped subscriptions: bounded, and their requests admitted against their credits.
    capped: Arc<CappedHub>,
    reader: Mutex<()>,
    ledger: Arc<RequestLedger>,
    /// Local messages the capped hub has not taken yet, as the inbox's local queue.
    local: parking_lot::Mutex<VecDeque<Arc<InboundMessage>>>,
    refuse_local: AtomicBool,
    refused_sends: Arc<parking_lot::Mutex<HashSet<SocketAddr>>>,
    /// Sends the requests that wait in the ledger, as the last capped subscription does. Only that
    /// one's `observe` sees them.
    route: parking_lot::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    events_tx: RwLock<broadcast::Sender<NetworkEvent>>,
    tip: AtomicU32,
    connected: AtomicU32,
    disconnects: AtomicU64,
}

impl crate::network::ledger::RoutePeer for PeerRef {
    fn id(&self) -> crate::network::ledger::PeerId {
        self.id()
    }
    fn in_flight_bytes(&self) -> u64 {
        0
    }
    fn cap(&self) -> u64 {
        u64::MAX
    }
    fn serving_rate(&self) -> u64 {
        1
    }
    fn served(&self) -> u64 {
        1
    }
}

impl Default for MockNetworkManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MockNetworkManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(1024);
        let capped = Arc::new(CappedHub::new());
        let ledger = Arc::new(RequestLedger::new(Arc::new(TokioClock), capped.clone()));
        Self {
            sent: Default::default(),
            sent_to: Default::default(),
            broadcasts: Mutex::new(Vec::new()),
            misbehaved: Default::default(),
            sent_on: Default::default(),
            open: Arc::new(parking_lot::Mutex::new(vec![PeerRef::mock(test_socket_address(1), 0)])),
            next_connection: AtomicU64::new(1),
            capped,
            reader: Mutex::new(()),
            ledger,
            local: parking_lot::Mutex::default(),
            refuse_local: AtomicBool::new(false),
            refused_sends: Default::default(),
            route: Default::default(),
            events_tx: RwLock::new(events_tx),
            tip: AtomicU32::new(0),
            connected: AtomicU32::new(1),
            disconnects: AtomicU64::new(0),
        }
    }

    /// Close the network event bus, which fails the sync loop of a client
    /// running on this network.
    pub async fn close_network_events(&self) {
        *self.events_tx.write().await = broadcast::Sender::new(1);
    }

    pub async fn sent_messages(&self) -> Vec<NetworkMessage> {
        self.sent.lock().clone()
    }

    pub async fn sent_to_messages(&self) -> Vec<(SocketAddr, NetworkMessage)> {
        self.sent_to.lock().clone()
    }

    pub async fn broadcast_messages(&self) -> Vec<NetworkMessage> {
        self.broadcasts.lock().await.clone()
    }

    /// The addresses `misbehaving` bans for a day: each reported one but a filter kick's.
    pub async fn banned_peers(&self) -> Vec<SocketAddr> {
        self.misbehaved().into_iter().filter(|(_, why)| !why.kicks()).map(|(a, _)| a).collect()
    }

    pub fn misbehaved(&self) -> Vec<(SocketAddr, Misbehaviour)> {
        self.misbehaved.lock().iter().map(|(p, why)| (p.addr(), *why)).collect()
    }

    pub async fn clear_sent(&self) {
        self.sent.lock().clear();
        self.sent_to.lock().clear();
        self.sent_on.lock().clear();
        self.broadcasts.lock().await.clear();
    }

    pub(crate) fn capped_route(
        &self,
        kinds: &[MessageType],
        cap: SubCap,
        observe: impl Fn(&NetworkMessage) + Send + Sync + 'static,
    ) -> Subscription {
        let (open, ledger) = (self.open.clone(), self.ledger.clone());
        let (sent, sent_to, sent_on) =
            (self.sent.clone(), self.sent_to.clone(), self.sent_on.clone());
        let refused = self.refused_sends.clone();
        let costs = crate::network::ledger::ResponseCosts::new();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let peers = open.lock();
            ledger.end_pins_off(|pin| peers.iter().any(|p| p.id() == pin));
            for (conn, attempt, _) in ledger.route(&peers, &costs) {
                if refused.lock().contains(&conn.addr()) {
                    ledger.unreserve(attempt);
                    continue;
                }
                let pin = ledger.pin_for_test(attempt);
                if let Some(r) = ledger.attach(attempt, conn, vec![]) {
                    r.send_if_live(std::time::Duration::from_secs(30), |_, msg| {
                        if let Some(p) = peers.iter().find(|p| Some(p.id()) == pin) {
                            sent_to.lock().push((p.addr(), msg.clone()));
                            sent_on.lock().push((p.clone(), msg.clone()));
                        } else {
                            sent.lock().push(msg.clone());
                        }
                        observe(msg);
                    });
                }
            }
        });
        *self.route.lock() = Some(wake.clone());
        Subscription::new(&self.capped, kinds, cap, self.ledger.clone(), wake)
    }

    /// Sends the requests that wait in the ledger, such as one whose reply was incomplete. The
    /// network does so at least once a second; here only a new request or a cancel does.
    pub fn route(&self) {
        let route = self.route.lock().clone();
        if let Some(route) = route {
            route();
        }
    }

    /// The capped subscriptions' requests not yet answered or cancelled.
    pub fn capped_requests_in_play(&self) -> usize {
        self.ledger.len()
    }

    /// Makes `dispatch_local` refuse, as a full local queue does.
    pub fn refuse_local(&self, refuse: bool) {
        self.refuse_local.store(refuse, Ordering::SeqCst);
    }

    /// Makes a send to `addr` return `false`, as a lost connection does.
    pub fn refuse_send_to(&self, addr: SocketAddr, refuse: bool) {
        let mut refused = self.refused_sends.lock();
        match refuse {
            true => refused.insert(addr),
            false => refused.remove(&addr),
        };
    }

    pub fn set_tip(&self, tip: u32) {
        self.tip.store(tip, Ordering::SeqCst);
    }

    /// Sets the number of connected peers, `test_socket_address(1..=n)`. Going from some to
    /// none counts a disconnect.
    pub fn set_connected(&self, n: u32) {
        let old = self.connected.swap(n, Ordering::SeqCst);
        let mut open = self.open.lock();
        for gone in open.iter().skip(n as usize) {
            self.ledger.disconnected(gone.id());
        }
        open.truncate(n as usize);
        for i in open.len()..n as usize {
            open.push(PeerRef::mock(
                test_socket_address((i + 1) as u8),
                self.next_connection.fetch_add(1, Ordering::Relaxed),
            ));
        }
        if old != 0 && n == 0 {
            self.disconnects.fetch_add(1, Ordering::Release);
        }
    }

    pub(crate) fn peer(&self, addr: SocketAddr) -> PeerRef {
        self.open
            .lock()
            .iter()
            .find(|p| p.addr() == addr)
            .cloned()
            .unwrap_or_else(|| PeerRef::mock(addr, u64::MAX - u64::from(addr.port())))
    }

    #[cfg(test)]
    pub(crate) fn set_peer_version(&self, addr: SocketAddr, version: u32) {
        let mut open = self.open.lock();
        if let Some(peer) = open.iter_mut().find(|p| p.addr() == addr) {
            *peer = peer.clone().with_protocol_version(version);
        }
    }

    pub async fn inject(&self, peer: SocketAddr, msg: NetworkMessage) {
        self.inject_inbound(peer, msg.into()).await
    }

    /// Like [`Self::inject`], with the decode-time data (e.g. `headers2` hashes).
    pub async fn inject_inbound(&self, peer: SocketAddr, msg: InboundMessage) {
        let _reader = self.reader.lock().await;
        let from = self.peer(peer);
        let request = self.ledger.response(from.id(), &msg).and_then(|m| m.tag);
        let msg = Arc::new(msg.with_sender(from));
        while !self.deliver(peer, &msg, request.clone()) {
            self.capped.space().notified().await;
        }
    }

    fn deliver(
        &self,
        peer: SocketAddr,
        shared: &Arc<InboundMessage>,
        request: Option<crate::network::Tag>,
    ) -> bool {
        let from = shared.sender().cloned().unwrap_or_else(|| self.peer(peer));
        let kind = MessageType::from_cmd(shared.cmd());
        if let Some(kind) = kind.filter(|kind| self.capped.wants(*kind)) {
            if self
                .capped
                .offer(
                    from.clone(),
                    kind,
                    shared.clone(),
                    shared.retained_bytes().expect("subscribed message kind"),
                    request.map(|tag| (tag, ())),
                )
                .is_err()
            {
                return false;
            }
        }
        true
    }

    /// Delivers the queued local messages in order until the capped hub refuses one.
    fn flush_local(&self, local: &mut VecDeque<Arc<InboundMessage>>) {
        while local.front().is_some_and(|msg| self.deliver(test_socket_address(0), msg, None)) {
            local.pop_front();
        }
    }

    /// Loses every peer as the network does: the disconnect counted, then an empty
    /// `PeersUpdated` sent.
    pub async fn lose_all_peers(&self) {
        self.set_connected(0);
        self.emit_event(NetworkEvent::PeersUpdated {
            addresses: Vec::new(),
            best_height: self.tip(),
        })
        .await;
    }

    pub async fn emit_event(&self, event: NetworkEvent) {
        let _ = self.events_tx.read().await.send(event);
    }
}

#[async_trait]
impl NetworkManager for MockNetworkManager {
    async fn start(&self) {}

    async fn stop(&self) {}

    fn enqueue(&self, msg: NetworkMessage) -> bool {
        if untracked_refuses(&msg) {
            return false;
        }
        self.sent.lock().push(msg);
        true
    }

    async fn send_to(&self, peer: &PeerRef, msg: NetworkMessage) -> bool {
        let refused = self.refused_sends.lock().contains(&peer.addr());
        if !self.connection_open(peer) || untracked_refuses(&msg) || refused {
            return false;
        }
        self.sent_to.lock().push((peer.addr(), msg.clone()));
        self.sent_on.lock().push((peer.clone(), msg));
        true
    }

    fn connection_open(&self, peer: &PeerRef) -> bool {
        self.open.lock().iter().any(|p| p.conn() == peer.conn())
    }

    async fn broadcast(&self, msg: NetworkMessage) -> crate::error::NetworkResult<()> {
        if untracked_refuses(&msg) {
            return Err(crate::NetworkError::ProtocolError("a tracked request kind".into()));
        }
        self.broadcasts.lock().await.push(msg);
        if self.connected.load(Ordering::SeqCst) == 0 {
            return Err(crate::NetworkError::ConnectionFailed("No connected peers".to_string()));
        }
        Ok(())
    }

    fn dispatch_local(&self, msg: NetworkMessage) -> bool {
        if self.refuse_local.load(Ordering::SeqCst) {
            return false;
        }
        let mut local = self.local.lock();
        self.flush_local(&mut local);
        if local.len() >= LOCAL_QUEUE_LEN {
            return false;
        }
        let Some(decoded) = InboundMessage::normalize(msg) else {
            return false;
        };
        local.push_back(Arc::new(decoded));
        self.flush_local(&mut local);
        true
    }

    async fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
        self.capped_route(kinds, cap, |_| {})
    }

    fn request_answered(&self, id: RequestId) {
        self.ledger.request_answered(id);
    }

    fn cancel(&self, id: RequestId) {
        self.ledger.cancel(id);
    }

    fn events(&self) -> broadcast::Receiver<NetworkEvent> {
        // Only `close_network_events` writes, and never while a client subscribes.
        self.events_tx.try_read().expect("event bus is being replaced").subscribe()
    }

    fn tip(&self) -> u32 {
        self.tip.load(Ordering::SeqCst)
    }

    async fn connected_count(&self) -> u32 {
        self.connected.load(Ordering::SeqCst)
    }

    fn disconnects(&self) -> u64 {
        self.disconnects.load(Ordering::Acquire)
    }

    async fn connected_peers(&self) -> Vec<SocketAddr> {
        let connected = self.connected.load(Ordering::SeqCst);
        (1..=connected).map(|n| test_socket_address(n as u8)).collect()
    }

    async fn connected_peer_refs(&self) -> Vec<PeerRef> {
        self.open.lock().clone()
    }

    fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
        self.misbehaved.lock().push((peer.clone(), why));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{ConnId, SendRequest};
    use dashcore::BlockHash;

    impl MockNetworkManager {
        pub(crate) fn filter_entry(
            &self,
            start: u32,
        ) -> Option<(RequestId, u32, Option<crate::network::PeerId>)> {
            self.ledger.filter_entry(start)
        }

        pub(crate) async fn capped_reply(
            &self,
            sub: &mut Subscription,
            msg: NetworkMessage,
        ) -> crate::network::Inbound {
            self.inject(test_socket_address(1), msg).await;
            loop {
                match sub.recv().await.expect("test subscription stays open") {
                    crate::network::Inbound::CreditAvailable => continue,
                    item => return item,
                }
            }
        }

        pub(crate) async fn expire_after(
            &self,
            elapsed: std::time::Duration,
        ) -> crate::network::ledger::Expired {
            tokio::time::advance(elapsed).await;
            self.ledger.expire()
        }

        pub(crate) fn reader_waits(&self, addr: SocketAddr, waits: bool) {
            self.ledger.reader_waits(self.peer(addr).id(), waits);
        }

        pub(crate) fn live_peer(
            &self,
            key: &crate::network::RequestKey,
        ) -> Option<crate::network::PeerId> {
            self.ledger.live_peer(key)
        }

        pub(crate) fn fail_write(&self, id: RequestId) {
            self.ledger.fail_write_for_test(id);
        }

        pub(crate) fn sent_connections(&self) -> Vec<ConnId> {
            self.sent_on.lock().iter().map(|(p, _)| p.conn()).collect()
        }

        pub(crate) fn sent_on_messages(&self) -> Vec<(PeerRef, NetworkMessage)> {
            self.sent_on.lock().clone()
        }

        pub(crate) fn reported_connections(&self) -> Vec<(ConnId, Misbehaviour)> {
            self.misbehaved.lock().iter().map(|(p, why)| (p.conn(), *why)).collect()
        }
    }

    #[tokio::test]
    async fn coordinator_caps_every_manager() {
        use crate::client::{ClientConfig, DashSpvClient};
        use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
        use key_wallet_manager::WalletManager;
        let dir = tempfile::tempdir().unwrap();
        let config = ClientConfig::regtest().with_storage_path(dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let mock = MockNetworkManager::new();
        let hub = mock.capped.clone();
        let client = DashSpvClient::new(config, mock, wallet, vec![]).await.unwrap();
        client.run().await.unwrap();
        for kind in MessageType::ALL {
            assert_eq!(
                hub.wants(kind),
                !matches!(kind, MessageType::MerkleBlock | MessageType::NotFound),
                "{kind:?}"
            );
        }
        client.try_stop().await.unwrap();
    }

    #[tokio::test]
    async fn connected_peer_refs_follow_reconnections() {
        let net = MockNetworkManager::new();
        let old = net.peer(test_socket_address(1));
        assert_eq!(net.connected_peer_refs().await, std::slice::from_ref(&old));
        net.set_connected(0);
        assert!(net.connected_peer_refs().await.is_empty());
        net.set_connected(1);
        let live = net.peer(old.addr());
        assert_ne!(live.conn(), old.conn());
        assert_eq!(net.connected_peer_refs().await, [live]);
    }

    fn inv(n: u32) -> NetworkMessage {
        NetworkMessage::Inv(vec![dashcore::network::message_blockdata::Inventory::Block(
            BlockHash::dummy(n),
        )])
    }

    /// Review r2's nit 5: as the inbox's local queue, `dispatch_local` refuses only when
    /// `LOCAL_QUEUE_LEN` local messages wait, not because a peer's delivery is parked.
    #[tokio::test]
    async fn dispatch_local_refuses_only_when_its_queue_is_full() {
        use crate::network::Inbound;
        use futures::FutureExt;
        use std::num::NonZeroUsize;

        let mock = MockNetworkManager::new();
        let one = SubCap {
            msgs: NonZeroUsize::MIN,
            ..SubCap::for_kind(MessageType::Inv)
        };
        let mut sub = mock.subscribe(&[MessageType::Inv], one).await;
        let read = |sub: &mut Subscription| match sub.recv().now_or_never() {
            Some(Some(Inbound::Message {
                msg,
                ..
            })) => (*msg).clone().into_inner(),
            other => panic!("expected a message, got {other:?}"),
        };
        mock.inject(test_socket_address(1), inv(1)).await;
        mock.inject(test_socket_address(1), inv(2)).await;
        assert!(mock.dispatch_local(inv(3)), "refused behind a peer's parked delivery");
        for n in 4..4 + LOCAL_QUEUE_LEN as u32 {
            assert!(mock.dispatch_local(inv(n)), "refused local message {n}");
        }
        assert!(!mock.dispatch_local(inv(100)), "a full local queue took one more");
        for n in 1..=3 {
            assert_eq!(read(&mut sub), inv(n));
        }
        assert!(mock.dispatch_local(inv(101)), "a delivered message frees its place");
        assert_eq!(read(&mut sub), inv(4), "local messages keep their order");
    }

    #[tokio::test]
    async fn keyless_traffic_is_never_de_duplicated() {
        let mock = MockNetworkManager::new();

        assert!(mock.send(NetworkMessage::MemPool));
        assert!(mock.send(NetworkMessage::MemPool));

        assert_eq!(mock.sent_messages().await.len(), 2);
        assert_eq!(mock.capped_requests_in_play(), 0);
    }

    /// A capped subscription holds what its cap allows, a cancelled request returns its
    /// credit with one `CreditAvailable`, and dropping the subscription cancels the rest.
    #[tokio::test]
    async fn capped_subscriptions_are_bounded_and_cancel_returns_the_credit() {
        use crate::network::{BlockRequest, Inbound, RequestError, SubscriptionRequest};
        use futures::FutureExt;
        use std::num::NonZeroUsize;

        let mock = MockNetworkManager::new();
        let cap = SubCap {
            msgs: NonZeroUsize::MIN,
            bytes: NonZeroUsize::MIN,
            requests: NonZeroUsize::MIN,
        };
        let mut sub = mock.subscribe(&[MessageType::Inv], cap).await;
        let peer = test_socket_address(1);
        let inv = |n| {
            NetworkMessage::Inv(vec![dashcore::network::message_blockdata::Inventory::Block(
                BlockHash::dummy(n),
            )])
        };
        mock.inject(peer, inv(1)).await;
        mock.inject(peer, inv(2)).await;
        let third = mock.inject(peer, inv(3));
        tokio::pin!(third);
        assert!(third.as_mut().now_or_never().is_none(), "the third inject did not wait");
        for n in 1..=3 {
            let Some(Some(Inbound::Message {
                msg,
                ..
            })) = sub.recv().now_or_never()
            else {
                panic!("missing inventory message {n}");
            };
            assert_eq!(**msg, inv(n));
            if n == 1 {
                third.as_mut().await;
            }
        }

        let block = |n| BlockRequest {
            height: n,
            hash: BlockHash::dummy(n),
        };
        let first = sub.send_request(block(1)).expect("a credit is free");
        assert_eq!(sub.send_request(block(2)), Err(RequestError::NoCredit));
        assert_eq!(mock.capped_requests_in_play(), 1);
        mock.cancel(first);
        assert!(matches!(sub.recv().now_or_never(), Some(Some(Inbound::CreditAvailable))));
        assert!(sub.send_request(block(2)).is_ok(), "the marker's retry is admitted");
        drop(sub);
        assert_eq!(mock.capped_requests_in_play(), 0);
    }
}
