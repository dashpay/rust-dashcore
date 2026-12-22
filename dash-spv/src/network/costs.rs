use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashcore::consensus::encode;
use dashcore::hash_types::{ChainLockHash, InstantSendLockHash};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::{BlockHash, Txid};
use dashcore_hashes::sha256d;
use tokio::sync::{oneshot, Mutex};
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

pub struct Ledger {
    costs: Arc<ResponseCosts>,
    awaited: Mutex<Vec<Awaited>>,
    /// Who gets the reply to a request made with [`Self::await_reply`], and how many filter
    /// hashes it holds if it is a `cfheaders`.
    waiters: Mutex<Vec<(Reply, usize, oneshot::Sender<NetworkMessage>)>>,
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
            awaited: Mutex::new(Vec::new()),
            waiters: Mutex::new(Vec::new()),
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
        let Some(oldest) = self.awaited.lock().await.first().map(|a| a.sent) else {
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

    /// Returns where the reply to `msg` will arrive, if one message answers it: `count` filter
    /// hashes, the filter of one block, or a block.
    pub(super) async fn await_reply(
        &self,
        msg: &NetworkMessage,
        count: usize,
    ) -> Option<oneshot::Receiver<NetworkMessage>> {
        let [reply] = Reply::awaited(msg)[..] else {
            return None;
        };
        let (sender, receiver) = oneshot::channel();
        let mut waiters = self.waiters.lock().await;
        waiters.retain(|(_, _, waiter)| !waiter.is_closed());
        waiters.push((reply, count, sender));
        Some(receiver)
    }

    /// Removes and returns who waits for `msg`, if anyone does.
    pub(super) async fn take_waiter(
        &self,
        msg: &NetworkMessage,
    ) -> Option<oneshot::Sender<NetworkMessage>> {
        let answer = Self::answer(msg)?;
        let mut waiters = self.waiters.lock().await;
        let i =
            waiters.iter().position(|(r, count, w)| (*r, *count) == answer && !w.is_closed())?;
        Some(waiters.remove(i).2)
    }

    /// The request that `msg` alone answers, and the number of filter hashes it holds. A sync
    /// batch with the same last block is told apart by that.
    fn answer(msg: &NetworkMessage) -> Option<(Reply, usize)> {
        match msg {
            NetworkMessage::CFilter(filter) => Some((Reply::CFilters(filter.block_hash), 1)),
            NetworkMessage::CFHeaders(m) => Some((Reply::of(msg)?, m.filter_hashes.len())),
            NetworkMessage::Block(_) => Some((Reply::of(msg)?, 1)),
            _ => None,
        }
    }

    /// Whether filters of a batch are still owed.
    pub(super) async fn owes_filters(&self) -> bool {
        self.awaited.lock().await.iter().any(|a| matches!(a.reply, Reply::CFilters(_)))
    }

    /// Whether the peer owes `msg`, if it holds filter data. Any connected peer could otherwise
    /// answer for the one asked. Ask before [`Self::settle`].
    pub(super) async fn is_asked_for(&self, msg: &NetworkMessage) -> bool {
        let awaited = self.awaited.lock().await;
        match msg {
            NetworkMessage::CFHeaders(m) => {
                awaited.iter().any(|a| a.reply == Reply::CfHeaders(m.stop_hash))
            }
            // Which batch a filter belongs to is known only from the chain.
            NetworkMessage::CFilter(_) => {
                awaited.iter().any(|a| matches!(a.reply, Reply::CFilters(_)))
            }
            _ => true,
        }
    }

    /// Settles what `msg` answers and returns the requests it proves the peer skipped. A
    /// request the peer still owes a later copy of is not reported, since it may answer that.
    pub async fn settle(&self, msg: &NetworkMessage, size: u64) -> Vec<RequestKey> {
        let mut awaited = self.awaited.lock().await;
        if let Some(answer) = Self::answer(msg) {
            let waiters = self.waiters.lock().await;
            if waiters.iter().any(|(r, count, w)| (*r, *count) == answer && !w.is_closed()) {
                // It can be part of a batch still arriving, so it proves nothing skipped.
                if let Some(i) = awaited.iter().rposition(|a| a.reply == answer.0) {
                    *self.last_answer.lock().await = Instant::now();
                    self.release(awaited.remove(i).cost);
                }
                return Vec::new();
            }
        }
        let i = match msg {
            NetworkMessage::NotFound(inv) => {
                for reply in inv.iter().filter_map(Reply::of_item) {
                    if let Some(i) = awaited.iter().position(|a| a.reply == reply) {
                        *self.last_answer.lock().await = Instant::now();
                        self.release(awaited.remove(i).cost);
                    }
                }
                return Vec::new();
            }
            NetworkMessage::CFilter(filter) => {
                let Some(i) = awaited.iter().position(|a| matches!(a.reply, Reply::CFilters(_)))
                else {
                    return Vec::new();
                };
                *self.last_answer.lock().await = Instant::now();
                awaited[i].bytes += size;
                let stop = Reply::CFilters(filter.block_hash);
                let Some(i) = awaited.iter().position(|a| a.reply == stop) else {
                    return Vec::new();
                };
                i
            }
            msg => {
                let Some(reply) = Reply::of(msg) else {
                    return Vec::new();
                };
                let Some(i) = awaited.iter().position(|a| a.reply == reply) else {
                    return Vec::new();
                };
                *self.last_answer.lock().await = Instant::now();
                awaited[i].bytes += size;
                i
            }
        };
        let mut a = awaited.remove(i);
        let mut keys = Vec::new();
        if a.reply.in_order() {
            let (skipped, kept): (Vec<Awaited>, Vec<Awaited>) =
                awaited.drain(..i).partition(|earlier| earlier.reply.in_order());
            awaited.splice(0..0, kept);
            // Most replies skip nothing, and they need no set of everything still owed.
            let owed: HashSet<Reply> = if skipped.is_empty() {
                HashSet::new()
            } else {
                awaited.iter().map(|later| later.reply).collect()
            };
            for earlier in skipped {
                self.release(earlier.cost);
                // Only a skipped filter batch holds bytes, those of filters streamed after it.
                // They can belong to this reply only if it ends a filter batch too.
                if earlier.reply.kind() == a.reply.kind() {
                    a.bytes += earlier.bytes;
                }
                if !owed.contains(&earlier.reply) {
                    // Whoever waits for it need not wait longer.
                    self.waiters.lock().await.retain(|(r, ..)| *r != earlier.reply);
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
    use dashcore::hash_types::{FilterHash, FilterHeader};
    use dashcore::network::message_blockdata::GetHeadersMessage;
    use dashcore::network::message_filter::{CFHeaders, CFilter, GetCFilters};
    use dashcore::network::message_headers2::Headers2Message;
    use dashcore::{Block, Header};
    use test_case::test_case;
    use tokio::time;

    fn locator() -> GetHeadersMessage {
        GetHeadersMessage::new(vec![BlockHash::dummy(1)], BlockHash::dummy(0))
    }

    fn cfheaders(stop: u32) -> NetworkMessage {
        NetworkMessage::CFHeaders(CFHeaders {
            filter_type: 0,
            stop_hash: BlockHash::dummy(stop),
            previous_filter_header: FilterHeader::all_zeros(),
            filter_hashes: Vec::new(),
        })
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

    /// Filter data counts only from the peer it was asked of, and `cfheaders` only for the
    /// batch asked for. A peer announces headers and transactions unasked.
    #[test_case(None, cfheaders(3), false; "cfheaders without a request")]
    #[test_case(Some(get_cfheaders(3)), cfheaders(3), true; "cfheaders asked for")]
    #[test_case(Some(get_cfheaders(3)), cfheaders(4), false; "cfheaders of another batch")]
    #[test_case(Some(get_cfheaders(3)), cfilter(3), false; "a cfilter without a request")]
    #[test_case(Some(get_cfilter_range(1, 3)), cfilter(2), true; "a cfilter within a batch")]
    #[test_case(None, NetworkMessage::Headers(Vec::new()), true; "a headers announcement")]
    #[tokio::test]
    async fn filter_data_must_be_asked_for(
        request: Option<NetworkMessage>,
        reply: NetworkMessage,
        asked: bool,
    ) {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        if let Some(request) = request {
            ledger.charge(&request).await;
        }

        assert_eq!(ledger.is_asked_for(&reply).await, asked);

        // Answered once, it is not asked for any more.
        ledger.settle(&reply, 100).await;
        if matches!(reply, NetworkMessage::CFHeaders(_)) {
            assert!(!ledger.is_asked_for(&reply).await);
        }
    }

    /// The filter an audit asks for can be one of a batch the peer still sends. The batch is
    /// not taken for skipped then, and nor is one whose `cfheaders` arrives first.
    #[tokio::test]
    async fn the_reply_to_a_question_settles_nothing_else() {
        let ledger = Ledger::new(Arc::new(ResponseCosts::new()));
        ledger.charge(&get_cfilter_range(1, 5)).await;
        ledger.charge(&get_cfheaders(5)).await;
        let filter = ledger.await_reply(&get_cfilters(3), 1).await.unwrap();
        ledger.charge(&get_cfilters(3)).await;
        let header = ledger.await_reply(&get_cfheaders(5), 1).await.unwrap();
        ledger.charge(&get_cfheaders(5)).await;

        assert_eq!(ledger.settle(&cfilter(3), 100).await, []);
        assert!(ledger.take_waiter(&cfilter(3)).await.is_some());
        assert!(ledger.owes_filters().await);
        assert_eq!(ledger.settle(&cfilter(5), 100).await, []);
        assert!(!ledger.owes_filters().await);
        drop(filter);

        let batch = NetworkMessage::CFHeaders(CFHeaders {
            filter_type: 0,
            stop_hash: BlockHash::dummy(5),
            previous_filter_header: FilterHeader::all_zeros(),
            filter_hashes: vec![FilterHash::all_zeros(); 5],
        });
        ledger.settle(&batch, 100).await;
        assert!(ledger.take_waiter(&batch).await.is_none(), "a batch is no answer to it");
        assert!(ledger.is_asked_for(&batch).await);
        drop(header);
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
    #[test_case(get_cfheaders(1), get_cfheaders(2), None, cfheaders(2), get_cfheaders(3) => true; "filter headers")]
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
}
