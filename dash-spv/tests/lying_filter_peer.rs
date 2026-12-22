//! A client with two peers over sockets, one of which lies about its compact filters.

use std::iter;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dash_spv::client::{ClientConfig, DashSpvClient};
use dash_spv::network::{PeerNetworkManager, TransportPreference};
use dash_spv::test_utils::{create_test_wallet, next_unused_receive_address, MockNode};
use dash_spv::{EventHandler, Network, SyncEvent};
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

fn drain(events: &mut mpsc::UnboundedReceiver<SyncEvent>) -> Vec<SyncEvent> {
    iter::from_fn(|| events.try_recv().ok()).collect()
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

/// Whatever one of two peers says about the filters, the wallet finds its payments. The honest
/// peer joins once the client has asked the other one.
#[test_case(|node| node.with_empty_filters_from(LIE); "empty filters with headers to match")]
#[test_case(|node| node.with_made_up_hash(LIE); "a filter hash without a filter")]
#[test_case(|node| node.with_made_up_hash(TIP as usize); "a filter hash without a filter at the tip")]
#[tokio::test(flavor = "multi_thread")]
async fn one_lying_peer_of_two_changes_nothing(lie: fn(MockNode) -> MockNode) {
    let (node, wallet, wallet_id) = paying_node().await;
    let (liar, sent) = lie(node.clone()).serve(opened()).await;
    let join = Arc::new(Notify::new());
    let (honest, _) = node.serve(join.clone()).await;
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

/// A client whose only peer hides its payments finds them once an honest one joins.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_peer_that_joins_later_uncovers_the_lie() {
    let (node, wallet, wallet_id) = paying_node().await;
    let (liar, sent) = node.clone().with_empty_filters_from(LIE).serve(opened()).await;
    let join = Arc::new(Notify::new());
    let (honest, _) = node.serve(join.clone()).await;
    let storage = TempDir::new().unwrap();

    let (client, mut events) = start(storage.path(), vec![liar, honest], &wallet).await;
    wait_for_balance(&wallet, &wallet_id, 0).await;
    assert!(sent.load(Ordering::SeqCst) > 0);
    drain(&mut events);

    join.notify_one();
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    let rejected: Vec<u32> = drain(&mut events)
        .iter()
        .filter_map(|event| match event {
            SyncEvent::FilterHeadersRejected {
                height,
                ..
            } => Some(*height),
            _ => None,
        })
        .collect();
    assert_eq!(rejected, [LIE as u32]);
    client.stop().await;
}

/// What a client stored from a lying peer is repaired after a restart, also when the wallet
/// was persisted as synced past it.
#[test_case(|node| node.with_empty_filters_from(LIE), TIP; "empty filters with headers to match")]
#[test_case(|node| node.with_made_up_hash(LIE), 0; "a filter hash without a filter")]
#[tokio::test(flavor = "multi_thread")]
async fn wrong_stored_filter_headers_are_repaired_after_a_restart(
    lie: fn(MockNode) -> MockNode,
    synced_to: u32,
) {
    let (node, wallet, wallet_id) = paying_node().await;
    let (liar, _) = lie(node.clone()).serve(opened()).await;
    let (honest, _) = node.serve(opened()).await;
    let storage = TempDir::new().unwrap();
    let (client, mut events) = start(storage.path(), vec![liar], &wallet).await;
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
    .expect("the filter headers of the lying peer are stored");
    sleep(Duration::from_secs(1)).await;
    client.stop().await;
    drop(client);
    assert_eq!(balance(&wallet, &wallet_id).await, 0);
    assert_eq!(wallet.read().await.wallet_synced_height(&wallet_id), synced_to);

    let (client, _events) = start(storage.path(), vec![honest], &wallet).await;
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
    drop(client);

    // Another start may scan some blocks again and still ends up the same.
    let (client, _events) = start(storage.path(), vec![honest], &wallet).await;
    wait_for_balance(&wallet, &wallet_id, 2 * PAYMENT).await;
    client.stop().await;
}
