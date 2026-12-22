//! A regtest node over a small made chain, honest or lying about its filters.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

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
use tokio::sync::Notify;
use tokio_util::codec::FramedRead;

/// A block paying `script`, that spends an output of a key of its own. The input shows that key
/// unless `hides_key`.
fn block_paying(
    parent: &Block,
    height: u32,
    script: ScriptBuf,
    hides_key: bool,
) -> (Block, BlockFilter) {
    let mut key = [height as u8; 33];
    key[0] = 2;
    key[1..5].copy_from_slice(&height.to_le_bytes());
    let mut signature = [height as u8; 71];
    signature[0] = 0x30;
    let spent = ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(hash160::Hash::hash(&key)));
    let input = |txid, script_sig| TxIn {
        previous_output: OutPoint::new(txid, u32::MAX),
        script_sig,
        ..TxIn::default()
    };
    let transaction = |input, value, script_pubkey| Transaction {
        version: 1,
        lock_time: 0,
        input: vec![input],
        output: vec![TxOut {
            value,
            script_pubkey,
        }],
        special_transaction_payload: None,
    };
    let miner = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([1; 20]));
    let coinbase_script = Builder::new().push_int(i64::from(height)).into_script();
    let mut payment_script = Builder::new().push_slice(signature);
    if !hides_key {
        payment_script = payment_script.push_slice(key);
    }
    let payment_script = payment_script.into_script();
    let coinbase = transaction(input(Txid::all_zeros(), coinbase_script), 1, miner.clone());
    let source = Txid::from_raw_hash(sha256d::Hash::hash(&height.to_le_bytes()));
    let payment = transaction(input(source, payment_script), 100_000, script.clone());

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

/// What a [`MockNode`] says about its chain. The filter headers follow from the filter hashes.
#[derive(Clone)]
pub struct MockNode {
    pub blocks: Vec<Block>,
    /// Filters it serves. It does not answer for those it has not.
    pub filters: Vec<Option<BlockFilter>>,
    hashes: Vec<FilterHash>,
    /// Filter header below the genesis block, all zeros on an honest node.
    base: FilterHeader,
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
            hashes: filters.iter().map(hash_of).collect(),
            filters: filters.into_iter().map(Some).collect(),
            base: FilterHeader::all_zeros(),
        }
    }

    /// The same node with `filter` for the block at `height`.
    pub fn with_filter(mut self, height: usize, filter: BlockFilter) -> Self {
        self.hashes[height] = hash_of(&filter);
        self.filters[height] = Some(filter);
        self
    }

    /// The same node with a made-up filter hash at `height`, for which it serves no filter.
    pub fn with_made_up_hash(mut self, height: usize) -> Self {
        self.hashes[height] = FilterHash::from_raw_hash(sha256d::Hash::hash(b"made up"));
        self.filters[height] = None;
        self
    }

    /// The same node with empty filters from `height` on.
    pub fn with_empty_filters_from(mut self, height: usize) -> Self {
        for height in height..self.blocks.len() {
            self = self.with_filter(height, BlockFilter::new(&[0]));
        }
        self
    }

    /// The same node with a made-up filter header below its first one.
    pub fn with_made_up_base(mut self) -> Self {
        self.base = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"made up"));
        self
    }

    pub fn headers(&self) -> Vec<Header> {
        self.blocks.iter().map(|block| block.header).collect()
    }

    pub fn filter_headers(&self) -> Vec<FilterHeader> {
        self.hashes
            .iter()
            .scan(self.base, |previous, hash| {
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
                        None => self.base,
                    },
                    filter_hashes: self.hashes[start..=stop].to_vec(),
                })]
            }
            NetworkMessage::GetCFilters(get) => {
                let start = get.start_height as usize;
                let Some(stop) = self.position(&get.stop_hash).filter(|stop| start <= *stop) else {
                    return vec![];
                };
                (start..=stop)
                    .filter_map(|height| {
                        Some(NetworkMessage::CFilter(CFilter {
                            filter_type: 0,
                            block_hash: self.blocks[height].block_hash(),
                            filter: self.filters[height].as_ref()?.content.clone(),
                        }))
                    })
                    .collect()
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
            NetworkMessage::Ping(nonce) => vec![NetworkMessage::Pong(*nonce)],
            _ => vec![],
        }
    }

    /// Serves the node on loopback, answering handshakes once `open` is notified. Returns its
    /// address and how many `cfheaders` it sent.
    pub async fn serve(self, open: Arc<Notify>) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("bound address");
        let sent = Arc::new(AtomicUsize::new(0));
        let node = Arc::new(self);
        let counter = Arc::clone(&sent);
        tokio::spawn(async move {
            open.notified().await;
            while let Ok((stream, client)) = listener.accept().await {
                let (node, sent) = (Arc::clone(&node), Arc::clone(&counter));
                tokio::spawn(async move { node.converse(stream, client, &sent).await });
            }
        });
        (addr, sent)
    }

    async fn converse(&self, stream: TcpStream, client: SocketAddr, sent: &AtomicUsize) {
        let (reader, mut writer) = stream.into_split();
        let mut reader = FramedRead::new(reader, RawNetworkMessageCodec);
        while let Some(Ok(raw)) = reader.next().await {
            let replies = match &raw.payload {
                NetworkMessage::Version(_) => {
                    vec![NetworkMessage::Version(self.version(client)), NetworkMessage::Verack]
                }
                request => self.answer(request),
            };
            for payload in replies {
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
