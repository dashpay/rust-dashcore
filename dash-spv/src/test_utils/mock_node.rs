//! A regtest node over a small made chain, honest or lying about its filters.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashcore::bip158::{BlockFilter, BlockFilterWriter};
use dashcore::blockdata::constants::genesis_block;
use dashcore::blockdata::script::Builder;
use dashcore::consensus::encode::serialize;
use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::address::Address as NetworkAddress;
use dashcore::network::constants::{ServiceFlags, PROTOCOL_VERSION};
use dashcore::network::message::{NetworkMessage, RawNetworkMessage, RawNetworkMessageCodec};
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_filter::{CFHeaders, CFilter};
use dashcore::network::message_network::VersionMessage;
use dashcore::{
    Block, BlockHash, Header, Network, OutPoint, PubkeyHash, ScriptBuf, Transaction, TxIn, TxOut,
    Txid,
};
use dashcore_hashes::{hash160, sha256d};
use futures::StreamExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio::time::sleep;
use tokio_util::codec::FramedRead;

/// The public key that signs the input of the block at `height`, and the script that spends.
fn spent_script(height: u32) -> ([u8; 33], ScriptBuf) {
    let mut key = [2; 33];
    key[1..].copy_from_slice(&sha256d::Hash::hash(&height.to_le_bytes()).to_byte_array());
    let hash = PubkeyHash::from_raw_hash(hash160::Hash::hash(&key));
    (key, ScriptBuf::new_p2pkh(&hash))
}

/// A block paying `script`, whose input shows the key of the script it spends unless it `hides`
/// that, and its filter.
fn block_paying(
    parent: &Block,
    height: u32,
    script: ScriptBuf,
    hides: bool,
) -> (Block, BlockFilter) {
    let (key, spent) = spent_script(height);
    let transaction = |txid, script_sig, value, script_pubkey| Transaction {
        version: 1,
        lock_time: 0,
        input: vec![TxIn {
            previous_output: OutPoint::new(txid, u32::MAX),
            script_sig,
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value,
            script_pubkey,
        }],
        special_transaction_payload: None,
    };
    let miner = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([1; 20]));
    let coinbase_script = Builder::new().push_int(i64::from(height)).into_script();
    let coinbase = transaction(Txid::all_zeros(), coinbase_script, 1, miner.clone());
    let source = Txid::from_raw_hash(sha256d::Hash::hash(&height.to_le_bytes()));
    let mut script_sig = Builder::new().push_slice([0x30; 71]);
    if !hides {
        script_sig = script_sig.push_slice(key);
    }
    let payment = transaction(source, script_sig.into_script(), 100_000, script.clone());

    let mut block = Block {
        header: Header {
            prev_blockhash: parent.block_hash(),
            time: parent.header.time + 150,
            nonce: 0,
            ..parent.header
        },
        txdata: vec![coinbase, payment],
    };
    block.header.merkle_root = block.compute_merkle_root().expect("the block has transactions");
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }

    let filter = filter_of(&block, &[&miner, &script, &spent].map(|script| script.as_bytes()));
    (block, filter)
}

/// The filter of `block` if it holds `elements`.
pub fn filter_of(block: &Block, elements: &[&[u8]]) -> BlockFilter {
    let mut content = Vec::new();
    let mut writer = BlockFilterWriter::new(&mut content, block);
    for element in elements {
        writer.add_element(element);
    }
    writer.finish().expect("writing to memory");
    BlockFilter::new(&content)
}

/// How long a [`MockNode`] waits with the answer to a request, `None` if it ignores it.
pub type Wait = fn(&NetworkMessage) -> Option<Duration>;

/// What a [`MockNode`] says about its chain. The filter headers follow from the filter hashes.
#[derive(Clone)]
pub struct MockNode {
    pub blocks: Vec<Block>,
    /// Filters it serves. It does not answer for those it has not.
    pub filters: Vec<Option<BlockFilter>>,
    /// Messages it sends after every pong and before its filters.
    pub extra: Vec<NetworkMessage>,
    /// How long it pauses before the message with this index when it sends filters.
    pub pause: Option<(usize, Duration)>,
    hashes: Vec<FilterHash>,
}

impl MockNode {
    /// An honest node on a chain of `count` blocks above genesis, in which `pay` chooses the
    /// script each height pays.
    pub fn honest(count: u32, pay: impl Fn(u32) -> ScriptBuf) -> Self {
        Self::honest_hiding(count, pay, None)
    }

    /// An honest node like that of [`Self::honest`], in whose block at `hiding` the input does
    /// not show what it spends.
    pub fn honest_hiding(count: u32, pay: impl Fn(u32) -> ScriptBuf, hiding: Option<u32>) -> Self {
        let genesis = genesis_block(Network::Regtest);
        let script = genesis.txdata[0].output[0].script_pubkey.clone();
        let mut chain = vec![(genesis.clone(), filter_of(&genesis, &[script.as_bytes()]))];
        for height in 1..=count {
            let (parent, _) = &chain[chain.len() - 1];
            let next = block_paying(parent, height, pay(height), hiding == Some(height));
            chain.push(next);
        }
        let (blocks, filters): (Vec<_>, Vec<_>) = chain.into_iter().unzip();
        Self {
            blocks,
            extra: Vec::new(),
            pause: None,
            hashes: filters.iter().map(hash_of).collect(),
            filters: filters.into_iter().map(Some).collect(),
        }
    }

    /// The script the block at `height` spends.
    pub fn spent_script(&self, height: u32) -> ScriptBuf {
        spent_script(height).1
    }

    /// The same node with `filter` for the block at `height`.
    pub fn with_filter(mut self, height: usize, filter: BlockFilter) -> Self {
        self.hashes[height] = hash_of(&filter);
        self.filters[height] = Some(filter);
        self
    }

    /// The same node with one element too many in its filter for the block at `height`.
    pub fn with_surplus_filter(self, height: usize) -> Self {
        let spent = self.spent_script(height as u32);
        self.with_filter_of(height, &[spent.as_bytes(), &[7; 30]])
    }

    /// The same node, whose filter for the block at `height` has another script in place of the
    /// spent one.
    pub fn with_another_spend(self, height: usize) -> Self {
        self.with_filter_of(height, &[&[7; 25]])
    }

    /// The same node, whose filter for the block at `height` holds its outputs and `others`.
    fn with_filter_of(self, height: usize, others: &[&[u8]]) -> Self {
        let block = &self.blocks[height];
        let outputs = block.txdata.iter().map(|tx| tx.output[0].script_pubkey.as_bytes());
        let held: Vec<&[u8]> = outputs.chain(others.iter().copied()).collect();
        let filter = filter_of(block, &held);
        self.with_filter(height, filter)
    }

    /// The same node with a made-up filter hash at `height`, for which it serves no filter.
    pub fn with_made_up_hash(mut self, height: usize) -> Self {
        self.hashes[height] = FilterHash::from_raw_hash(sha256d::Hash::hash(b"made up"));
        self.filters[height] = None;
        self
    }

    /// The same node, which sends another filter for the block at `height` than it has the filter
    /// hash of.
    pub fn with_corrupt_filter(mut self, height: usize) -> Self {
        self.filters[height] = Some(BlockFilter::new(&[7; 40]));
        self
    }

    /// The same node with empty filters from `height` on.
    pub fn with_empty_filters_from(mut self, height: usize) -> Self {
        for height in height..self.blocks.len() {
            self = self.with_filter(height, BlockFilter::new(&[0]));
        }
        self
    }

    pub fn headers(&self) -> Vec<Header> {
        self.blocks.iter().map(|block| block.header).collect()
    }

    pub fn filter_headers(&self) -> Vec<FilterHeader> {
        self.hashes
            .iter()
            .scan(FilterHeader::all_zeros(), |previous, hash| {
                *previous = hash.filter_header(previous);
                Some(*previous)
            })
            .collect()
    }

    fn position(&self, hash: &BlockHash) -> Option<usize> {
        self.blocks.iter().position(|block| block.block_hash() == *hash)
    }

    /// The messages the node answers `request` with.
    pub fn answer(&self, request: &NetworkMessage) -> Vec<NetworkMessage> {
        match request {
            NetworkMessage::GetHeaders(get) => {
                let known = get.locator_hashes.iter().find_map(|hash| self.position(hash));
                let next = known.map_or(1, |known| known + 1);
                vec![NetworkMessage::Headers(
                    self.headers().into_iter().skip(next).take(2_000).collect(),
                )]
            }
            NetworkMessage::GetCFHeaders(get) => {
                let start = get.start_height as usize;
                let Some(stop) = self.position(&get.stop_hash).filter(|stop| start <= *stop) else {
                    return vec![];
                };
                vec![NetworkMessage::CFHeaders(CFHeaders {
                    filter_type: 0,
                    stop_hash: get.stop_hash,
                    previous_filter_header: match start.checked_sub(1) {
                        Some(below) => self.filter_headers()[below],
                        None => FilterHeader::all_zeros(),
                    },
                    filter_hashes: self.hashes[start..=stop].to_vec(),
                })]
            }
            NetworkMessage::GetCFilters(get) => {
                let start = get.start_height as usize;
                let Some(stop) = self.position(&get.stop_hash).filter(|stop| start <= *stop) else {
                    return vec![];
                };
                let filters = (start..=stop).filter_map(|height| {
                    Some(NetworkMessage::CFilter(CFilter {
                        filter_type: 0,
                        block_hash: self.blocks[height].block_hash(),
                        filter: self.filters[height].as_ref()?.content.clone(),
                    }))
                });
                self.extra.iter().cloned().chain(filters).collect()
            }
            NetworkMessage::GetData(items) => items
                .iter()
                .filter_map(|item| match item {
                    Inventory::Block(hash) => {
                        self.position(hash).map(|i| NetworkMessage::Block(self.blocks[i].clone()))
                    }
                    _ => None,
                })
                .collect(),
            NetworkMessage::Ping(nonce) => {
                [&[NetworkMessage::Pong(*nonce)], self.extra.as_slice()].concat()
            }
            _ => vec![],
        }
    }

    /// Serves the node on loopback, answering handshakes once `open` is notified. It answers each
    /// request after the time `wait` returns, or not at all. Returns its address and how many
    /// `cfheaders` it sent.
    pub async fn serve(self, open: Arc<Notify>, wait: Wait) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("bound address");
        let sent = Arc::new(AtomicUsize::new(0));
        let node = Arc::new(self);
        let counter = Arc::clone(&sent);
        tokio::spawn(async move {
            open.notified().await;
            while let Ok((stream, client)) = listener.accept().await {
                let (node, sent) = (Arc::clone(&node), Arc::clone(&counter));
                tokio::spawn(node.converse(stream, client, sent, wait));
            }
        });
        (addr, sent)
    }

    async fn converse(
        self: Arc<Self>,
        stream: TcpStream,
        client: SocketAddr,
        sent: Arc<AtomicUsize>,
        wait: Wait,
    ) {
        let (reader, writer) = stream.into_split();
        let writer = Arc::new(Mutex::new(writer));
        let mut reader = FramedRead::new(reader, RawNetworkMessageCodec);
        while let Some(Ok(raw)) = reader.next().await {
            let (replies, waited) = match &raw.payload {
                NetworkMessage::Version(_) => (
                    vec![NetworkMessage::Version(self.version(client)), NetworkMessage::Verack],
                    Duration::ZERO,
                ),
                request => match wait(request) {
                    Some(waited) => (self.answer(request), waited),
                    None => continue,
                },
            };
            let pause =
                self.pause.filter(|_| matches!(raw.payload, NetworkMessage::GetCFilters(_)));
            let (writer, sent) = (Arc::clone(&writer), Arc::clone(&sent));
            let answer = async move {
                sleep(waited).await;
                let mut writer = writer.lock().await;
                for (i, payload) in replies.into_iter().enumerate() {
                    if let Some((_, wait)) = pause.filter(|(at, _)| *at == i) {
                        sleep(wait).await;
                    }
                    if matches!(payload, NetworkMessage::CFHeaders(_)) {
                        sent.fetch_add(1, Ordering::SeqCst);
                    }
                    let magic = Network::Regtest.magic();
                    let frame = serialize(&RawNetworkMessage {
                        magic,
                        payload,
                    });
                    if writer.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            };
            if waited.is_zero() && pause.is_none() {
                answer.await;
            } else {
                tokio::spawn(answer);
            }
        }
    }

    fn version(&self, client: SocketAddr) -> VersionMessage {
        let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
        let local: SocketAddr = ([127, 0, 0, 1], 0).into();
        VersionMessage {
            version: PROTOCOL_VERSION,
            services,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| now.as_secs() as i64),
            receiver: NetworkAddress::new(&client, ServiceFlags::NETWORK),
            sender: NetworkAddress::new(&local, services),
            nonce: 1,
            user_agent: "/mock-node:0.1/".to_owned(),
            start_height: self.blocks.len() as i32 - 1,
            relay: false,
            mn_auth_challenge: [0; 32],
            masternode_connection: false,
        }
    }
}

fn hash_of(filter: &BlockFilter) -> FilterHash {
    FilterHash::from_raw_hash(sha256d::Hash::hash(&filter.content))
}
