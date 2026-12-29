//! A dashj-style BIP37 client: what the node sends for a `MSG_FILTERED_BLOCK`, on the wire and in
//! order. The node is Core's or, with `DASHD_FRONT=rdashd`, rdashd.

use std::net::SocketAddr;
use std::time::Duration;

use dash_spv::Network;
use dashcore::bloom::BloomFilter;
use dashcore::network::address::Address as NetAddress;
use dashcore::network::constants::ServiceFlags;
use dashcore::network::message::{NetworkMessage, RawNetworkMessage, RawNetworkMessageCodec};
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_bloom::{BloomFlags, FilterLoad};
use dashcore::network::message_network::VersionMessage;
use dashcore::{Address, Amount, BlockHash, Txid};
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::time;
use tokio_util::codec::Framed;

use super::setup::{wait_for_controller_islock, TestContext};

/// How long a node may take to send what a step waits for.
const PATIENCE: Duration = Duration::from_secs(60);

/// One V1 connection that asked for no transactions in its `version`, as dashj does before it
/// loads its filter.
struct Bip37Client(Framed<TcpStream, RawNetworkMessageCodec>);

impl Bip37Client {
    async fn connect(node: SocketAddr) -> Self {
        let stream = TcpStream::connect(node).await.expect("connect to the node");
        let mut client = Self(Framed::new(stream, RawNetworkMessageCodec));
        let nobody = NetAddress::new(&node, ServiceFlags::NONE);
        client
            .send(NetworkMessage::Version(VersionMessage::new(
                ServiceFlags::NONE,
                0,
                nobody.clone(),
                nobody,
                1,
                "/bip37-order-test/".to_string(),
                0,
                false,
                [0; 32],
            )))
            .await;
        client.wait_for("version", |m| matches!(m, NetworkMessage::Version(_))).await;
        client.send(NetworkMessage::Verack).await;
        client.wait_for("verack", |m| matches!(m, NetworkMessage::Verack)).await;
        client
    }

    async fn send(&mut self, payload: NetworkMessage) {
        let message = RawNetworkMessage {
            magic: Network::Regtest.magic(),
            payload,
        };
        self.0.send(&message).await.expect("send to the node");
    }

    /// The next message, its pings answered.
    async fn next(&mut self, what: &str) -> NetworkMessage {
        loop {
            let message = time::timeout(PATIENCE, self.0.next())
                .await
                .unwrap_or_else(|_| panic!("no {what} within {PATIENCE:?}"))
                .unwrap_or_else(|| panic!("the node disconnected before {what}"))
                .unwrap_or_else(|e| panic!("waiting for {what}: {e}"));
            match message.payload {
                NetworkMessage::Ping(nonce) => self.send(NetworkMessage::Pong(nonce)).await,
                payload => return payload,
            }
        }
    }

    async fn wait_for(&mut self, what: &str, wanted: impl Fn(&NetworkMessage) -> bool) {
        while !wanted(&self.next(what).await) {}
    }

    /// Waits until the node has announced an item `wanted` accepts.
    async fn wait_for_inv(&mut self, what: &str, wanted: impl Fn(&Inventory) -> bool) {
        let announces = |m: &NetworkMessage| matches!(m, NetworkMessage::Inv(items) if items.iter().any(&wanted));
        self.wait_for(what, announces).await;
    }

    /// Asks for `block` filtered, and returns what the node sends up to the `pong` of a `ping`
    /// sent right after, without the announcements in between.
    async fn filtered_block(&mut self, block: BlockHash) -> Vec<NetworkMessage> {
        const NONCE: u64 = 37;
        self.send(NetworkMessage::GetData(vec![Inventory::FilteredBlock(block)])).await;
        self.send(NetworkMessage::Ping(NONCE)).await;
        let mut reply = Vec::new();
        loop {
            match self.next("the filtered block's pong").await {
                NetworkMessage::Pong(NONCE) => return reply,
                NetworkMessage::Inv(_) => {}
                message => reply.push(message),
            }
        }
    }
}

/// `MSG_FILTERED_BLOCK` for a block with two watched, InstantSend-locked payments and one that is
/// not watched: `merkleblock` proving the two, then their `tx`s, then their `isdlock`s, each in
/// block order, and nothing about the third. Without a filter the node sends nothing.
///
/// ChainLocks are off: once a block is ChainLocked, a node drops the InstantSend locks of its
/// transactions, and the reply has none.
// Core: net_processing.cpp ProcessGetBlockData, the IsMsgFilteredBlk branch
#[tokio::test]
async fn test_filtered_block_is_merkleblock_then_txs_then_islocks() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };
    ctx.blocking(|mn| {
        mn.mine_dkg_cycle().expect("a DKG cycle");
        let off = 4_070_908_800i64;
        mn.controller.rpc_call("sporkupdate", &["SPORK_19_CHAINLOCKS_ENABLED".into(), off.into()]);
        for node in &mn.masternodes {
            let seen = || {
                let sporks = node.try_rpc_call("spork", &["show".into()]);
                sporks.is_some_and(|sporks| sporks["SPORK_19_CHAINLOCKS_ENABLED"] == off)
            };
            let start = std::time::Instant::now();
            while !seen() {
                assert!(start.elapsed() < PATIENCE, "a masternode did not get the spork");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    })
    .await;

    let addresses: Vec<Address> =
        ctx.blocking(|mn| (0..3).map(|_| mn.controller.get_new_address()).collect()).await;
    let (watched, unwatched) = addresses.split_at(2);
    let mut filter = BloomFilter::new(10, 1e-9, 0, BloomFlags::All).expect("a filter");
    for address in watched {
        filter.insert(address.payload().as_pubkey_hash().expect("P2PKH").as_ref());
    }

    let mut client = Bip37Client::connect(ctx.mn_ctx.controller_addr).await;
    let mut unfiltered = Bip37Client::connect(ctx.mn_ctx.controller_addr).await;
    client.send(NetworkMessage::FilterLoad(FilterLoad::from_bloom_filter(&filter))).await;

    // One at a time: concurrent signing sessions can time out on the small regtest quorum.
    let mut watched_txids = Vec::new();
    let mut unwatched_txid = None;
    for address in [&unwatched[0], &watched[0], &watched[1]] {
        let to = address.clone();
        let txid = ctx
            .blocking(move |mn| mn.controller.send_to_address(&to, Amount::from_sat(50_000_000)))
            .await;
        wait_for_controller_islock(&mut ctx, &txid, 60).await;
        if address == &unwatched[0] {
            unwatched_txid = Some(txid);
        } else {
            client
                .wait_for_inv("the watched transaction's lock", |i| {
                    matches!(i, Inventory::InstantSendLock(_))
                })
                .await;
            watched_txids.push(txid);
        }
    }

    let block = ctx
        .blocking(|mn| {
            mn.bump_mocktime(1);
            let miner = mn.controller.get_new_address();
            mn.controller.generate_blocks(1, &miner)[0]
        })
        .await;
    client.wait_for_inv("the block", |i| *i == Inventory::Block(block)).await;
    let block_txids: Vec<Txid> = ctx
        .blocking(move |mn| {
            let block = mn.controller.rpc_call("getblock", &[block.to_string().into(), 1.into()]);
            serde_json::from_value(block["tx"].clone()).expect("the block's txids")
        })
        .await;
    let expected: Vec<Txid> =
        block_txids.iter().filter(|txid| watched_txids.contains(txid)).copied().collect();
    assert_eq!(expected.len(), 2, "the block has both watched payments");
    // The masternodes' fork signal can be in it too, when it reaches the miner only after the DKG.
    let unwatched_txid = unwatched_txid.expect("the unwatched payment was sent");
    assert!(block_txids.contains(&unwatched_txid), "the block has the unwatched payment");

    let reply = client.filtered_block(block).await;
    let order: Vec<&str> = reply.iter().map(NetworkMessage::cmd).collect();
    assert_eq!(order, ["merkleblock", "tx", "tx", "isdlock", "isdlock"]);
    let NetworkMessage::MerkleBlock(merkle) = &reply[0] else {
        unreachable!("checked by its command");
    };
    assert_eq!(merkle.header.block_hash(), block);
    let (mut proved, mut positions) = (Vec::new(), Vec::new());
    merkle.extract_matches(&mut proved, &mut positions).expect("the partial tree proves its root");
    assert_eq!(proved, expected);
    let sent: Vec<Txid> = reply[1..]
        .iter()
        .map(|message| match message {
            NetworkMessage::Tx(tx) => tx.txid(),
            NetworkMessage::ISLock(lock) => lock.txid,
            other => unreachable!("{} is not a tx or an isdlock", other.cmd()),
        })
        .collect();
    assert_eq!(sent, [&expected[..], &expected[..]].concat());

    let without_filter = unfiltered.filtered_block(block).await;
    let filtered_block = ["merkleblock", "tx", "isdlock"];
    assert!(
        !without_filter.iter().any(|message| filtered_block.contains(&message.cmd())),
        "a client with no filter gets no filtered block"
    );
}
