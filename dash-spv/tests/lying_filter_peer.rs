//! A client with two peers over sockets, one of which lies about its compact filters.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dash_spv::client::{ClientConfig, DashSpvClient};
use dash_spv::network::{MessageType, NetworkManager, PeerNetworkManager, TransportPreference};
use dash_spv::test_utils::{create_test_wallet, next_unused_receive_address, MockNode, Wait};
use dash_spv::{EventHandler, Network, SyncEvent};
use dashcore::bip158::BlockFilter;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::{GetCFHeaders, GetCFilters};
use dashcore::{PubkeyHash, ScriptBuf};
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::{WalletId, WalletInterface, WalletManager};
use tempfile::TempDir;
use test_case::test_case;
use tokio::sync::{mpsc, Notify, RwLock};
use tokio::time::{sleep, timeout};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon about";
const TIP: u32 = 60;
/// Heights of the blocks that pay the wallet, all above the first lie.
const PAID: [u32; 2] = [35, 60];
const PAYMENT: u64 = 100_000;
const LIE: usize = 30;

type Wallet = Arc<RwLock<WalletManager<ManagedWalletInfo>>>;
type Client = DashSpvClient<WalletManager<ManagedWalletInfo>, PeerNetworkManager>;

struct Events(mpsc::UnboundedSender<SyncEvent>);

impl EventHandler for Events {
    fn on_sync_event(&self, event: &SyncEvent) {
        let _ = self.0.send(event.clone());
    }
}

async fn start(
    storage: &Path,
    peers: Vec<SocketAddr>,
    wallet: &Wallet,
) -> (Client, mpsc::UnboundedReceiver<SyncEvent>) {
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    config.storage_path = storage.to_path_buf();
    config.peers = peers;
    config.enable_masternodes = false;
    config.transport_preference = TransportPreference::V1Only;
    let (sender, events) = mpsc::unbounded_channel();
    let network = PeerNetworkManager::new(&config).await;
    let client =
        DashSpvClient::new(config, network, wallet.clone(), vec![Arc::new(Events(sender))])
            .await
            .unwrap();
    client.run().await.unwrap();
    (client, events)
}

async fn balance(wallet: &Wallet, id: &WalletId) -> u64 {
    wallet.read().await.get_wallet_info(id).unwrap().balance().total()
}

async fn wait_for_balance(wallet: &Wallet, id: &WalletId, expected: u64) {
    let found = timeout(Duration::from_secs(60), async {
        while balance(wallet, id).await != expected
            || wallet.read().await.wallet_synced_height(id) != TIP
        {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "balance {} of {expected}, synced to {} of {TIP}",
        balance(wallet, id).await,
        wallet.read().await.wallet_synced_height(id)
    );
}

/// An honest node on a chain that pays the wallet at [`PAID`], and the wallet.
async fn paying_node() -> (MockNode, Wallet, WalletId) {
    let (wallet, wallet_id) = create_test_wallet(MNEMONIC, Network::Regtest);
    let address = next_unused_receive_address(&wallet, &wallet_id).await;
    let node = MockNode::honest(TIP, |height| {
        if PAID.contains(&height) {
            address.script_pubkey()
        } else {
            ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([height as u8; 20]))
        }
    });
    (node, wallet, wallet_id)
}

fn opened() -> Arc<Notify> {
    let open = Arc::new(Notify::new());
    open.notify_one();
    open
}

fn at_once(_: &NetworkMessage) -> Option<Duration> {
    Some(Duration::ZERO)
}

/// Sends its filters late, after another peer was asked for them too.
fn late_filters(request: &NetworkMessage) -> Option<Duration> {
    Some(match request {
        NetworkMessage::GetCFilters(_) => Duration::from_secs(4),
        _ => Duration::ZERO,
    })
}

fn no_filters(request: &NetworkMessage) -> Option<Duration> {
    (!matches!(request, NetworkMessage::GetCFilters(_))).then_some(Duration::ZERO)
}

fn no_blocks(request: &NetworkMessage) -> Option<Duration> {
    (!matches!(request, NetworkMessage::GetData(_))).then_some(Duration::ZERO)
}

fn all_from(lie: fn(MockNode, usize) -> MockNode, node: MockNode) -> MockNode {
    (LIE..=TIP as usize).fold(node, lie)
}

/// Whatever one of two peers sends or leaves out, filter sync goes on and the wallet finds its
/// payments. The honest peer joins once the client has the filter headers of the other one.
#[test_case(|node| node.with_corrupt_filter(LIE), at_once; "a filter against its own header")]
#[test_case(|node| node.with_made_up_hash(LIE), at_once; "a filter hash without a filter")]
#[test_case(|node| node.with_made_up_hash(TIP as usize), at_once; "a filter hash without a filter at the tip")]
#[test_case(|node| all_from(MockNode::with_made_up_hash, node), at_once; "many filter hashes without filters")]
#[test_case(|node| all_from(MockNode::with_made_up_hash, node), no_blocks; "many filter hashes without filters or blocks")]
#[test_case(|node| all_from(MockNode::with_surplus_filter, node), no_filters; "many surplus elements without filters")]
#[test_case(|node| all_from(MockNode::with_another_spend, node), late_filters; "many filters with another spent script that come late")]
#[test_case(|node| node.with_empty_filters_from(LIE), late_filters; "filters without the outputs that come late")]
#[test_case(|node| node.with_empty_filters_from(0), late_filters; "filters without the outputs from genesis on that come late")]
#[tokio::test]
async fn one_lying_peer_of_two_does_not_stop_the_sync(lie: fn(MockNode) -> MockNode, wait: Wait) {
    let (node, wallet, wallet_id) = paying_node().await;
    let (liar, sent) = lie(node.clone()).serve(opened(), wait).await;
    let join = Arc::new(Notify::new());
    let (honest, _) = node.serve(join.clone(), at_once).await;
    let storage = TempDir::new().unwrap();

    let (client, _events) = start(storage.path(), vec![liar, honest], &wallet).await;
    let asked = timeout(Duration::from_secs(30), async {
        while sent.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    });
    asked.await.expect("the lying peer is asked");
    join.notify_one();

    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
}

fn late_blocks(request: &NetworkMessage) -> Option<Duration> {
    Some(match request {
        NetworkMessage::GetData(_) => Duration::from_secs(8),
        _ => Duration::ZERO,
    })
}

fn late_filters_and_blocks(request: &NetworkMessage) -> Option<Duration> {
    late_filters(request).max(late_blocks(request))
}

/// An objection counts also after the request for the filters is over. The lying peer leaves out a
/// payment and has another spent script at a lower height. The honest one is asked second. It has
/// objected to the script and pauses when the reply of the other one ends the request. While the
/// batch waits for the block of that script, it objects to the filter without the payment too.
#[tokio::test]
async fn an_objection_counts_after_the_request_is_over() {
    let (mut node, wallet, wallet_id) = paying_node().await;
    let liar = node.clone().with_another_spend(LIE);
    let liar = liar.with_filter(PAID[0] as usize, BlockFilter::new(&[0]));
    let (liar, sent) = liar.serve(opened(), late_filters_and_blocks).await;
    let join = Arc::new(Notify::new());
    node.pause = Some((LIE + 1, Duration::from_secs(4)));
    let (honest, _) = node.serve(join.clone(), late_blocks).await;
    let storage = TempDir::new().unwrap();

    let (client, _events) = start(storage.path(), vec![liar, honest], &wallet).await;
    let asked = timeout(Duration::from_secs(30), async {
        while sent.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    });
    asked.await.expect("the lying peer is asked");
    join.notify_one();

    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
}

/// Runs a client with one peer until it has all filter headers of `node`, and no filters.
async fn store_filter_headers(node: MockNode, storage: &Path, wallet: &Wallet, id: &WalletId) {
    let (peer, _) = node.serve(opened(), no_filters).await;
    let (client, mut events) = start(storage, vec![peer], wallet).await;
    timeout(Duration::from_secs(60), async {
        while !matches!(
            events.recv().await,
            Some(SyncEvent::FilterHeadersStored {
                end_height: TIP,
                ..
            })
        ) {}
    })
    .await
    .expect("the filter headers are stored");
    client.stop().await;
    assert_eq!(balance(wallet, id).await, 0);
}

/// A client that stopped at a wrong filter header goes on after a restart with an honest peer.
#[tokio::test]
async fn a_client_stuck_at_a_wrong_filter_header_goes_on_after_a_restart() {
    let (node, wallet, wallet_id) = paying_node().await;
    let storage = TempDir::new().unwrap();
    let liar = node.clone().with_made_up_hash(LIE);
    store_filter_headers(liar, storage.path(), &wallet, &wallet_id).await;

    let (honest, _) = node.serve(opened(), at_once).await;
    let (client, _events) = start(storage.path(), vec![honest], &wallet).await;
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
}

/// Right filter headers stay while a lying peer is the only one for some time, so the wallet
/// finds its payments once an honest one joins.
#[test_case(|node| node.with_empty_filters_from(LIE); "filters without the outputs")]
#[test_case(|node| all_from(MockNode::with_surplus_filter, node); "filters with a surplus element")]
#[test_case(|node| all_from(MockNode::with_another_spend, node); "filters with another spent script")]
#[tokio::test]
async fn right_filter_headers_stay_with_a_lying_peer(lie: fn(MockNode) -> MockNode) {
    let (node, wallet, wallet_id) = paying_node().await;
    let storage = TempDir::new().unwrap();
    store_filter_headers(node.clone(), storage.path(), &wallet, &wallet_id).await;

    let (liar, _) = lie(node.clone()).serve(opened(), at_once).await;
    let join = Arc::new(Notify::new());
    let (honest, _) = node.serve(join.clone(), at_once).await;
    let (client, mut events) = start(storage.path(), vec![liar, honest], &wallet).await;
    sleep(Duration::from_secs(20)).await;
    join.notify_one();
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, SyncEvent::FilterHeadersRejected { .. }), "{event}");
    }
}

/// A peer proven wrong is not listened to again when it is the only one, or the client would start
/// over again and again, which cuts the handshake of any other peer. That holds also for filter
/// headers of a client before this one, which nobody knows the sender of.
#[test_case(false; "that sent the filter headers")]
#[test_case(true; "that sent only the filters")]
#[tokio::test]
async fn a_client_alone_with_a_proven_liar_waits_for_another_peer(are_stored: bool) {
    let (node, wallet, wallet_id) = paying_node().await;
    let mut liar = node.clone().with_empty_filters_from(LIE);
    // It shows the right filter too, so there is a dispute without another peer.
    liar.extra = node.answer(&NetworkMessage::GetCFilters(GetCFilters {
        filter_type: 0,
        start_height: LIE as u32,
        stop_hash: node.blocks[LIE].block_hash(),
    }));
    let storage = TempDir::new().unwrap();
    if are_stored {
        store_filter_headers(liar.clone(), storage.path(), &wallet, &wallet_id).await;
    }
    let (liar, sent) = liar.serve(opened(), at_once).await;
    let join = Arc::new(Notify::new());
    let (honest, _) = node.serve(join.clone(), at_once).await;

    let (client, mut events) = start(storage.path(), vec![liar, honest], &wallet).await;
    let is_rejection = |event| matches!(event, SyncEvent::FilterHeadersRejected { .. });
    timeout(Duration::from_secs(60), async {
        while !is_rejection(events.recv().await.expect("the client runs")) {}
    })
    .await
    .expect("the filter header is proven wrong");
    // Longer than a struck out peer is kept out while the peers can still change.
    sleep(Duration::from_secs(25)).await;
    while let Ok(event) = events.try_recv() {
        assert!(!is_rejection(event), "it was asked again");
    }
    assert!(sent.load(Ordering::SeqCst) < 10);

    join.notify_one();
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
}

/// Filters and filter headers count only from a peer that was asked for them.
#[tokio::test]
async fn filter_data_nobody_asked_for_is_dropped() {
    let mut node = MockNode::honest(2, |_| ScriptBuf::new());
    let stop_hash = node.blocks[2].block_hash();
    let requests = [
        NetworkMessage::GetCFHeaders(GetCFHeaders {
            filter_type: 0,
            start_height: 0,
            stop_hash,
        }),
        NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: 0,
            stop_hash,
        }),
    ];
    node.extra = requests.iter().flat_map(|request| node.answer(request)).collect();
    assert_eq!(node.extra.len(), 4);
    node.extra.push(NetworkMessage::Headers(node.headers()));
    let (peer, _) = node.serve(opened(), at_once).await;

    let storage = TempDir::new().unwrap();
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    config.storage_path = storage.path().to_path_buf();
    config.peers = vec![peer];
    config.transport_preference = TransportPreference::V1Only;
    let network = PeerNetworkManager::new(&config).await;
    let types = [MessageType::CfHeaders, MessageType::CFilter, MessageType::Headers];
    let mut messages = network.subscribe(&types).await;
    network.start().await;
    let first = timeout(Duration::from_secs(30), messages.recv()).await.unwrap().unwrap();
    assert_eq!(first.1.cmd(), "headers");
    network.stop().await;
}
