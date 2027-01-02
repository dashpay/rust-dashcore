use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashcore::consensus::encode;
use dashcore::hash_types::{ChainLockHash, InstantSendLockHash};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::{BlockHash, Txid};
use dashcore_hashes::sha256d;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::network::broker::RequestKey;

const HEADERS_RESP_BYTES: u64 = 2000 * 81;
/// Dash Core sends up to 8000 compressed headers of about 43 bytes each.
pub(super) const HEADERS2_RESP_BYTES: u64 = 8000 * 43;
const CFHEADERS_RESP_BYTES: u64 = 2000 * 32 + 65;
const RESP_BYTES_ALPHA: f64 = 0.3;
const REPLY_KINDS: usize = 10;
const RESP_BYTES_BOOTSTRAP: [u64; REPLY_KINDS] = [
    HEADERS_RESP_BYTES,
    HEADERS2_RESP_BYTES,
    CFHEADERS_RESP_BYTES,
    256 << 10,
    32 << 10,
    1 << 10,
    1 << 10,
    1 << 10,
    64 << 10,
    1 << 20,
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Reply {
    Headers,
    Headers2,
    CfHeaders(BlockHash),
    CFilters(BlockHash),
    Block(BlockHash),
    Tx(Txid),
    InstantLock(InstantSendLockHash),
    ChainLock(ChainLockHash),
    MnListDiff(BlockHash),
    QrInfo,
}

impl Reply {
    fn kind(&self) -> usize {
        match self {
            Reply::Headers => 0,
            Reply::Headers2 => 1,
            Reply::CfHeaders(_) => 2,
            Reply::CFilters(_) => 3,
            Reply::Block(_) => 4,
            Reply::Tx(_) => 5,
            Reply::InstantLock(_) => 6,
            Reply::ChainLock(_) => 7,
            Reply::MnListDiff(_) => 8,
            Reply::QrInfo => 9,
        }
    }

    fn awaited(msg: &NetworkMessage) -> Vec<Reply> {
        match msg {
            NetworkMessage::GetHeaders(_) => vec![Reply::Headers],
            NetworkMessage::GetHeaders2(_) => vec![Reply::Headers2],
            NetworkMessage::GetCFHeaders(m) => vec![Reply::CfHeaders(m.stop_hash)],
            NetworkMessage::GetCFilters(m) => vec![Reply::CFilters(m.stop_hash)],
            NetworkMessage::GetData(inv) => inv.iter().filter_map(Reply::of_item).collect(),
            NetworkMessage::GetMnListD(m) => vec![Reply::MnListDiff(m.block_hash)],
            NetworkMessage::GetQRInfo(_) => vec![Reply::QrInfo],
            _ => Vec::new(),
        }
    }

    /// Whether a peer sends this reply for every such request it serves, and never unasked.
    /// Peers answer in request order, so such a reply proves the peer skipped every earlier
    /// request of these kinds it still owes.
    fn in_order(&self) -> bool {
        matches!(self, Reply::CfHeaders(_) | Reply::CFilters(_) | Reply::Block(_))
    }

    /// Returns the broker key of the request this reply answers, if the broker tracks it.
    fn request_key(&self) -> Option<RequestKey> {
        match self {
            Reply::CfHeaders(hash) => Some(RequestKey::CfHeaders(*hash)),
            Reply::CFilters(hash) => Some(RequestKey::CFilters(*hash)),
            Reply::Block(hash) => Some(RequestKey::Block(*hash)),
            _ => None,
        }
    }

    fn of_item(item: &Inventory) -> Option<Reply> {
        match item {
            Inventory::Block(hash) => Some(Reply::Block(*hash)),
            Inventory::Transaction(txid) => Some(Reply::Tx(*txid)),
            Inventory::InstantSendLock(hash) => Some(Reply::InstantLock(*hash)),
            Inventory::ChainLock(hash) => Some(Reply::ChainLock(*hash)),
            _ => None,
        }
    }

    fn of(msg: &NetworkMessage) -> Option<Reply> {
        Some(match msg {
            NetworkMessage::Headers(_) => Reply::Headers,
            NetworkMessage::Headers2(_) => Reply::Headers2,
            NetworkMessage::CFHeaders(m) => Reply::CfHeaders(m.stop_hash),
            NetworkMessage::Block(block) => Reply::Block(block.block_hash()),
            NetworkMessage::Tx(tx) => Reply::Tx(tx.txid()),
            NetworkMessage::ISLock(lock) => Reply::InstantLock(lock.hash()),
            NetworkMessage::CLSig(lock) => Reply::ChainLock(ChainLockHash::from_raw_hash(
                sha256d::Hash::hash(&encode::serialize(lock)),
            )),
            NetworkMessage::MnListDiff(m) => Reply::MnListDiff(m.block_hash),
            NetworkMessage::QRInfo(_) => Reply::QrInfo,
            _ => return None,
        })
    }
}

/// Returns `msg` as a peer receives it. A peer that serves compressed headers gets a
/// `getheaders` as `getheaders2`.
pub(super) fn as_sent(msg: &NetworkMessage, headers2: bool) -> Cow<'_, NetworkMessage> {
    match msg {
        NetworkMessage::GetHeaders(m) if headers2 => {
            Cow::Owned(NetworkMessage::GetHeaders2(m.clone()))
        }
        _ => Cow::Borrowed(msg),
    }
}

pub struct ResponseCosts {
    expected: [AtomicU64; REPLY_KINDS],
}

impl ResponseCosts {
    pub fn new() -> Self {
        Self {
            expected: RESP_BYTES_BOOTSTRAP.map(AtomicU64::new),
        }
    }

    /// What the router budgets for `msg`, priced for a peer that serves compressed headers.
    /// The router prices a request before it picks a peer, and nearly every peer does.
    pub fn cost(&self, msg: &NetworkMessage) -> u64 {
        Reply::awaited(&as_sent(msg, true)).iter().map(|reply| self.expected(reply)).sum()
    }

    pub fn expected_kb(&self) -> [u64; REPLY_KINDS] {
        self.expected.each_ref().map(|e| e.load(Ordering::Relaxed) >> 10)
    }

    fn expected(&self, reply: &Reply) -> u64 {
        self.expected[reply.kind()].load(Ordering::Relaxed)
    }

    fn record(&self, reply: &Reply, bytes: u64) {
        if matches!(reply, Reply::Headers | Reply::Headers2 | Reply::CfHeaders(_)) {
            return;
        }
        let expected = &self.expected[reply.kind()];
        let cur = expected.load(Ordering::Relaxed) as f64;
        let next = RESP_BYTES_ALPHA * bytes as f64 + (1.0 - RESP_BYTES_ALPHA) * cur;
        expected.store(next as u64, Ordering::Relaxed);
    }
}

struct Awaited {
    reply: Reply,
    cost: u64,
    sent: Instant,
    bytes: u64,
}

/// The replies a peer owes in send order, indexed by reply so that finding one does not walk
/// them all.
#[derive(Default)]
struct Owed {
    by_seq: BTreeMap<u64, Awaited>,
    by_reply: HashMap<Reply, VecDeque<u64>>,
    next_seq: u64,
}

impl Owed {
    fn push(&mut self, awaited: Awaited) {
        self.by_reply.entry(awaited.reply).or_default().push_back(self.next_seq);
        self.by_seq.insert(self.next_seq, awaited);
        self.next_seq += 1;
    }

    /// Returns the send position of the oldest owed copy of `reply`.
    fn oldest(&self, reply: &Reply) -> Option<u64> {
        self.by_reply.get(reply).and_then(|seqs| seqs.front().copied())
    }

    fn remove(&mut self, seq: u64) -> Option<Awaited> {
        let awaited = self.by_seq.remove(&seq)?;
        if let Some(seqs) = self.by_reply.get_mut(&awaited.reply) {
            seqs.retain(|s| *s != seq);
            if seqs.is_empty() {
                self.by_reply.remove(&awaited.reply);
            }
        }
        Some(awaited)
    }
}

pub struct Ledger {
    costs: Arc<ResponseCosts>,
    awaited: Mutex<Owed>,
    last_answer: Mutex<Instant>,
    in_flight_bytes: AtomicU64,
    latency_ns: AtomicU64,
    latency_count: AtomicU64,
    latency_max_ns: AtomicU64,
}

impl Ledger {
    pub fn new(costs: Arc<ResponseCosts>) -> Self {
        Self {
            costs,
            awaited: Mutex::new(Owed::default()),
            last_answer: Mutex::new(Instant::now()),
            in_flight_bytes: AtomicU64::new(0),
            latency_ns: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            latency_max_ns: AtomicU64::new(0),
        }
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.in_flight_bytes.load(Ordering::Relaxed)
    }

    pub(super) fn expected_cost(&self, msg: &NetworkMessage) -> u64 {
        self.costs.cost(msg)
    }

    /// Returns how long the peer has owed a reply without answering anything, zero while it
    /// owes none.
    pub(super) async fn silent_for(&self) -> Duration {
        let Some(oldest) = self.awaited.lock().await.by_seq.first_key_value().map(|(_, a)| a.sent)
        else {
            return Duration::ZERO;
        };
        oldest.max(*self.last_answer.lock().await).elapsed()
    }

    pub fn latency_stats(&self) -> (u64, f64, f64) {
        let count = self.latency_count.load(Ordering::Relaxed);
        let avg_ms = self.latency_ns.load(Ordering::Relaxed) as f64 / count.max(1) as f64 / 1e6;
        (count, avg_ms, self.latency_max_ns.load(Ordering::Relaxed) as f64 / 1e6)
    }

    pub async fn charge(&self, msg: &NetworkMessage) {
        let mut awaited = self.awaited.lock().await;
        for reply in Reply::awaited(msg) {
            let cost = self.costs.expected(&reply);
            self.in_flight_bytes.fetch_add(cost, Ordering::Relaxed);
            awaited.push(Awaited {
                reply,
                cost,
                sent: Instant::now(),
                bytes: 0,
            });
        }
    }

    /// Whether the peer owes `msg`, if that is a `cfheaders`. Any connected peer could otherwise
    /// answer for the one asked. Ask before [`Self::settle`].
    pub(super) async fn is_asked_for(&self, msg: &NetworkMessage) -> bool {
        let NetworkMessage::CFHeaders(m) = msg else {
            return true;
        };
        self.awaited.lock().await.by_reply.contains_key(&Reply::CfHeaders(m.stop_hash))
    }

    /// Settles what `msg` answers and returns the requests it proves the peer skipped. A
    /// request the peer still owes a later copy of is not reported, since it may answer that.
    pub async fn settle(&self, msg: &NetworkMessage, size: u64) -> Vec<RequestKey> {
        let mut awaited = self.awaited.lock().await;
        let seq = match msg {
            NetworkMessage::NotFound(inv) => {
                let mut settled = false;
                for reply in inv.iter().filter_map(Reply::of_item) {
                    let Some(seq) = awaited.oldest(&reply) else {
                        continue;
                    };
                    if let Some(a) = awaited.remove(seq) {
                        self.release(a.cost);
                        settled = true;
                    }
                }
                if settled {
                    *self.last_answer.lock().await = Instant::now();
                }
                return Vec::new();
            }
            NetworkMessage::CFilter(filter) => {
                let Some(batch) =
                    awaited.by_seq.values_mut().find(|a| matches!(a.reply, Reply::CFilters(_)))
                else {
                    return Vec::new();
                };
                *self.last_answer.lock().await = Instant::now();
                batch.bytes += size;
                let Some(seq) = awaited.oldest(&Reply::CFilters(filter.block_hash)) else {
                    return Vec::new();
                };
                seq
            }
            msg => {
                let Some(seq) = Reply::of(msg).and_then(|reply| awaited.oldest(&reply)) else {
                    return Vec::new();
                };
                *self.last_answer.lock().await = Instant::now();
                if let Some(a) = awaited.by_seq.get_mut(&seq) {
                    a.bytes += size;
                }
                seq
            }
        };
        let Some(mut a) = awaited.remove(seq) else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        if a.reply.in_order() {
            let skipped: Vec<u64> = awaited
                .by_seq
                .range(..seq)
                .filter(|(_, earlier)| earlier.reply.in_order())
                .map(|(seq, _)| *seq)
                .collect();
            let skipped: Vec<Awaited> =
                skipped.into_iter().filter_map(|seq| awaited.remove(seq)).collect();
            for earlier in skipped {
                self.release(earlier.cost);
                // Only a skipped filter batch holds bytes, those of filters streamed after it.
                // They can belong to this reply only if it ends a filter batch too.
                if earlier.reply.kind() == a.reply.kind() {
                    a.bytes += earlier.bytes;
                }
                if awaited.oldest(&earlier.reply).is_none() {
                    keys.extend(earlier.reply.request_key());
                }
            }
        }
        self.release(a.cost);
        self.costs.record(&a.reply, a.bytes);
        let ns = a.sent.elapsed().as_nanos() as u64;
        self.latency_ns.fetch_add(ns, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_max_ns.fetch_max(ns, Ordering::Relaxed);
        keys
    }

    fn release(&self, cost: u64) {
        let _ = self
            .in_flight_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(cost)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::broker::request_keys;
    use crate::test_utils::{get_block, get_cfheaders, get_cfilter_range, get_cfilters};
    use dashcore::network::message::MAX_INV_SIZE;
    use dashcore::network::message_blockdata::GetHeadersMessage;
    use dashcore::network::message_filter::{CFHeaders, CFilter, GetCFilters};
    use dashcore::network::message_headers2::Headers2Message;
    use dashcore::{Block, Header};
    use std::ops::Range;
    use test_case::test_case;
    use tokio::time;

    fn locator() -> GetHeadersMessage {
        GetHeadersMessage::new(vec![BlockHash::dummy(1)], BlockHash::dummy(0))
    }

    fn cfilter(block: u32) -> NetworkMessage {
        NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: BlockHash::dummy(block),
            filter: Vec::new(),
        })
    }

    fn block(n: u32) -> NetworkMessage {
        NetworkMessage::Block(Block::dummy(n, Vec::new()))
    }

    fn headers2() -> NetworkMessage {
        NetworkMessage::Headers2(Headers2Message {
            headers: Vec::new(),
        })
    }

    /// The router costs a request before it picks the peer that may upgrade it.
    #[test_case(NetworkMessage::GetHeaders(locator()); "plain headers")]
    #[test_case(NetworkMessage::GetHeaders2(locator()); "compressed headers")]
    fn a_header_request_is_routed_at_the_compressed_reply_cost(request: NetworkMessage) {
        assert_eq!(ResponseCosts::new().cost(&request), 8000 * 43);
    }

    #[test_case(NetworkMessage::GetHeaders(locator()), true => NetworkMessage::GetHeaders2(locator()); "upgraded for a headers2 peer")]
    #[test_case(NetworkMessage::GetHeaders(locator()), false => NetworkMessage::GetHeaders(locator()); "kept for a plain peer")]
    #[test_case(NetworkMessage::GetHeaders2(locator()), false => NetworkMessage::GetHeaders2(locator()); "a getheaders2 is kept")]
    fn a_peer_receives_getheaders_as_it_serves_headers(
        request: NetworkMessage,
        headers2: bool,
    ) -> NetworkMessage {
        as_sent(&request, headers2).into_owned()
    }

    /// Charges `request` on a peer's ledger and settles it with `reply`.
    #[test_case(NetworkMessage::GetHeaders2(locator()), headers2(), 8000 * 43, 0; "a headers2 reply settles a getheaders2")]
    #[test_case(NetworkMessage::GetHeaders2(locator()), NetworkMessage::Headers(Vec::new()), 8000 * 43, 8000 * 43; "a plain headers announcement does not")]
    #[test_case(NetworkMessage::GetHeaders(locator()), NetworkMessage::Headers(Vec::new()), 2000 * 81, 0; "a peer without headers2 owes a plain reply")]
    #[tokio::test]
    async fn a_header_request_is_charged_and_settled_by_its_reply(
        request: NetworkMessage,
        reply: NetworkMessage,
        charged: u64,
        in_flight: u64,
    ) {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        ledger.charge(&request).await;
        assert_eq!(ledger.in_flight_bytes(), charged);

        ledger.settle(&reply, charged).await;
        assert_eq!(ledger.in_flight_bytes(), in_flight);
    }

    /// A `cfheaders` counts only from the peer it was asked of, for that batch, and once. A peer
    /// announces headers unasked.
    #[test_case(None, NetworkMessage::CFHeaders(CFHeaders::dummy(3)), false, false; "without a request")]
    #[test_case(Some(get_cfheaders(3)), NetworkMessage::CFHeaders(CFHeaders::dummy(3)), true, false; "asked for")]
    #[test_case(Some(get_cfheaders(3)), NetworkMessage::CFHeaders(CFHeaders::dummy(4)), false, false; "another batch")]
    #[test_case(None, NetworkMessage::Headers(Vec::new()), true, true; "a headers announcement")]
    #[tokio::test]
    async fn cfheaders_must_be_asked_for(
        request: Option<NetworkMessage>,
        reply: NetworkMessage,
        first: bool,
        again: bool,
    ) {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        if let Some(request) = request {
            ledger.charge(&request).await;
        }

        assert_eq!(ledger.is_asked_for(&reply).await, first);
        ledger.settle(&reply, 100).await;
        assert_eq!(ledger.is_asked_for(&reply).await, again);
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_is_silent_while_it_owes_a_reply_and_answers_nothing() {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        let second = Duration::from_secs(1);
        time::advance(second).await;
        assert_eq!(ledger.silent_for().await, Duration::ZERO, "it owes nothing");

        let request = NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: 1,
            stop_hash: BlockHash::dummy(2),
        });
        ledger.charge(&request).await;
        time::advance(second).await;
        assert_eq!(ledger.silent_for().await, second);

        ledger.settle(&cfilter(1), 10).await;
        assert_eq!(ledger.silent_for().await, Duration::ZERO, "part of a reply is an answer");
        time::advance(second).await;
        assert_eq!(ledger.silent_for().await, second);

        ledger.settle(&cfilter(2), 10).await;
        time::advance(second).await;
        assert_eq!(ledger.silent_for().await, Duration::ZERO, "it owes nothing anymore");
    }

    /// The peer skipped the first request of a kind it answers in order, so the reply to the second
    /// settles both, sized as if nothing was skipped. A streamed filter counts toward a filter
    /// batch only. Returns whether the skip is reported: not while a later copy is owed.
    #[test_case(get_cfheaders(1), get_cfheaders(2), None, NetworkMessage::CFHeaders(CFHeaders::dummy(2)), get_cfheaders(3) => true; "filter headers")]
    #[test_case(get_cfilters(1), get_cfilter_range(2, 3), Some(cfilter(2)), cfilter(3), get_cfilters(4) => true; "filters")]
    #[test_case(get_block(Header::dummy(1).block_hash()), get_block(Header::dummy(2).block_hash()), None, block(2), get_block(Header::dummy(3).block_hash()) => true; "blocks")]
    #[test_case(get_cfilters(1), get_block(Header::dummy(2).block_hash()), Some(cfilter(0)), block(2), get_cfilters(3) => true; "a filter batch before a block")]
    #[test_case(get_block(Header::dummy(1).block_hash()), get_block(Header::dummy(2).block_hash()), None, block(2), get_block(Header::dummy(1).block_hash()) => false; "a block asked again")]
    #[tokio::test]
    async fn a_reply_settles_the_requests_its_peer_skipped(
        skipped: NetworkMessage,
        served: NetworkMessage,
        streamed: Option<NetworkMessage>,
        reply: NetworkMessage,
        later: NetworkMessage,
    ) -> bool {
        let costs = Arc::new(ResponseCosts::new());
        let ledger = Ledger::new(costs.clone());
        let headers = NetworkMessage::GetHeaders2(locator());
        for request in [&headers, &skipped, &served, &later] {
            ledger.charge(request).await;
        }
        let owed = costs.cost(&headers) + costs.cost(&later);
        let unskipped = Arc::new(ResponseCosts::new());
        let alone = Ledger::new(unskipped.clone());
        alone.charge(&served).await;

        let mut reported = Vec::new();
        for ledger in [&ledger, &alone] {
            for msg in streamed.iter().chain([&reply]) {
                reported.extend(ledger.settle(msg, 100).await);
            }
        }
        assert_eq!(ledger.in_flight_bytes(), owed);
        assert_eq!(costs.cost(&served), unskipped.cost(&served));
        if !reported.is_empty() {
            assert_eq!(reported, request_keys(&skipped));
        }
        !reported.is_empty()
    }

    /// `notfound` messages settle one copy of each owed request they name, quickly even against
    /// a long ledger: many that name one unowed hash, then a full one.
    #[tokio::test]
    async fn a_notfound_settles_one_copy_of_each_request_it_names() {
        let blocks =
            |heights: Range<u32>| heights.map(|n| Inventory::Block(BlockHash::dummy(n))).collect();
        let owed = MAX_INV_SIZE as u32;
        let costs = Arc::new(ResponseCosts::new());
        let ledger = Ledger::new(costs.clone());
        let repeated = NetworkMessage::GetData(blocks(0..1));

        ledger.charge(&NetworkMessage::GetData(blocks(0..owed))).await;
        ledger.charge(&repeated).await;

        let start = Instant::now();

        for n in owed..owed + 10_000 {
            ledger.settle(&NetworkMessage::NotFound(blocks(n..n + 1)), 0).await;
        }
        ledger.settle(&NetworkMessage::NotFound(blocks(0..owed)), 0).await;

        assert!(start.elapsed() < Duration::from_secs(1), "took {:?}", start.elapsed());
        assert_eq!(ledger.in_flight_bytes(), costs.cost(&repeated));
    }

    /// A `notfound` settles the oldest copy of a repeated request, so a reply to a request sent
    /// between the copies does not report the request as skipped.
    #[tokio::test]
    async fn a_notfound_settles_the_oldest_copy() {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        let repeated = get_block(Header::dummy(1).block_hash());
        for request in [&repeated, &get_block(Header::dummy(2).block_hash()), &repeated] {
            ledger.charge(request).await;
        }
        let missing = vec![Inventory::Block(Header::dummy(1).block_hash())];

        ledger.settle(&NetworkMessage::NotFound(missing), 0).await;

        assert!(ledger.settle(&block(2), 100).await.is_empty());
    }
}
