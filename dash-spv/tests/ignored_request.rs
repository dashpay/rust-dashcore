//! A peer that ignores a request but keeps sending other messages.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dash_spv::client::ClientConfig;
use dash_spv::network::{MessageType, NetworkManager, PeerNetworkManager, TransportPreference};
use dashcore::consensus::encode::serialize;
use dashcore::hash_types::FilterHeader;
use dashcore::network::address::Address;
use dashcore::network::constants::{ServiceFlags, PROTOCOL_VERSION};
use dashcore::network::message::{NetworkMessage, RawNetworkMessage, RawNetworkMessageCodec};
use dashcore::network::message_filter::{CFHeaders, GetCFHeaders};
use dashcore::network::message_network::VersionMessage;
use dashcore::{BlockHash, Network};
use futures::StreamExt;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{interval, sleep, timeout};
use tokio_util::codec::FramedRead;

const SERVICES: ServiceFlags = ServiceFlags::NETWORK;

async fn send(stream: &mut (impl AsyncWriteExt + Unpin), payload: NetworkMessage) {
    let magic = Network::Regtest.magic();
    let _ = stream
        .write_all(&serialize(&RawNetworkMessage {
            magic,
            payload,
        }))
        .await;
}

fn version(client: SocketAddr) -> VersionMessage {
    let services = SERVICES | ServiceFlags::BLOOM | ServiceFlags::COMPACT_FILTERS;
    let local: SocketAddr = ([127, 0, 0, 1], 0).into();
    VersionMessage {
        version: PROTOCOL_VERSION,
        services,
        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
        receiver: Address::new(&client, SERVICES),
        sender: Address::new(&local, services),
        nonce: 1,
        user_agent: "/ignored-request-test:0.1/".to_owned(),
        start_height: 1,
        relay: false,
        mn_auth_challenge: [0; 32],
        masternode_connection: false,
    }
}

/// Answers `getcfheaders`, unless it is the first peer asked for them. That one announces headers
/// every second instead, also after it connected again.
async fn converse(
    stream: TcpStream,
    client: SocketAddr,
    address: SocketAddr,
    first: Arc<OnceLock<SocketAddr>>,
) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = FramedRead::new(reader, RawNetworkMessageCodec);
    let mut ticker = interval(Duration::from_secs(1));
    loop {
        let message = tokio::select! {
            message = reader.next() => message,
            _ = ticker.tick(), if first.get() == Some(&address) => {
                send(&mut writer, NetworkMessage::Headers(Vec::new())).await;
                continue;
            }
        };
        let Some(Ok(raw)) = message else {
            return;
        };
        match raw.payload {
            NetworkMessage::Version(_) => {
                send(&mut writer, NetworkMessage::Version(version(client))).await;
                send(&mut writer, NetworkMessage::Verack).await;
            }
            NetworkMessage::Ping(nonce) => send(&mut writer, NetworkMessage::Pong(nonce)).await,
            NetworkMessage::GetCFHeaders(get) => {
                if *first.get_or_init(|| address) == address {
                    continue;
                }
                let reply = CFHeaders {
                    filter_type: 0,
                    stop_hash: get.stop_hash,
                    previous_filter_header: FilterHeader::all_zeros(),
                    filter_hashes: Vec::new(),
                };
                send(&mut writer, NetworkMessage::CFHeaders(reply)).await;
            }
            _ => {}
        }
    }
}

/// The request goes to the other peer, whatever else the one that ignores it sends.
#[tokio::test]
async fn an_ignored_request_goes_to_another_peer() {
    let first = Arc::new(OnceLock::new());
    let mut peers = Vec::new();
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        peers.push(address);
        let first = Arc::clone(&first);
        tokio::spawn(async move {
            while let Ok((stream, client)) = listener.accept().await {
                tokio::spawn(converse(stream, client, address, Arc::clone(&first)));
            }
        });
    }
    let storage = TempDir::new().unwrap();
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    config.storage_path = storage.path().to_path_buf();
    config.peers = peers;
    config.transport_preference = TransportPreference::V1Only;
    let network = PeerNetworkManager::new(&config).await;
    let mut replies = network.subscribe(&[MessageType::CfHeaders]).await;
    network.start().await;
    timeout(Duration::from_secs(10), async {
        while network.connected_count().await < 2 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both peers connect");

    network
        .enqueue(
            0,
            NetworkMessage::GetCFHeaders(GetCFHeaders {
                filter_type: 0,
                start_height: 0,
                stop_hash: BlockHash::dummy(1),
            }),
        )
        .await;

    let reply = timeout(Duration::from_secs(40), replies.recv()).await;
    let (peer, _) = reply.expect("the other peer is asked").expect("the network runs");
    assert_ne!(Some(&peer), first.get());
    network.stop().await;
}
