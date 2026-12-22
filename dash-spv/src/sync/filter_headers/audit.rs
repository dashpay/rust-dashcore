//! Checks the stored filters and filter headers against the connected peers.
//!
//! The block tells which filter is wrong, since a filter must hold every output of its block. So
//! each height is settled on its own, and one honest peer is enough.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dashcore::bip158::BlockFilter;
use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_filter::{GetCFHeaders, GetCFilters};
use dashcore::{Block, BlockHash};
use dashcore_hashes::sha256d;
use futures::future::join_all;
use tokio::sync::RwLock;
use tokio::task::spawn_blocking;
use tokio::time::{timeout, Instant};

use crate::error::{SyncError, SyncResult};
use crate::network::NetworkManager;
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
use crate::sync::filter_headers::pipeline::FILTER_HEADERS_BATCH_SIZE;
use crate::types::HashedBlock;
use crate::validation::{BlockFilterCheck, BlockValidator, Validator};

/// How long a peer is checked at once, and how many of its differences are looked into. The
/// next check goes on from there.
const CHECK_TIME: Duration = Duration::from_secs(60);
pub(super) const MAX_DIFFERENCES: u32 = 20;
/// How long the peers have to show their filter for one block.
const SHOW_TIME: Duration = Duration::from_secs(30);

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct AuditOutcome {
    /// Highest height up to which the checked peer has no better filter than the stored ones.
    pub(super) checked: Option<u32>,
    /// Differences in which nothing was wrong.
    pub(super) differences: u32,
    /// Peers with a filter the block refutes, or that contradict themselves.
    pub(super) wrong: Vec<SocketAddr>,
    /// Peers that do not show the filter their filter header stands for.
    pub(super) withheld: Vec<SocketAddr>,
    /// Peers with a filter that gave way to a likelier one.
    pub(super) outdone: Vec<SocketAddr>,
    /// The block and content of a filter that matches the stored filter header.
    pub(super) filter: Option<(BlockHash, Vec<u8>)>,
    /// Height of a wrong stored filter header, and the right one.
    pub(super) correction: Option<(u32, FilterHeader)>,
}

/// What a block says about a filter, the worst first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Refuted,
    Possible,
    /// It is the one the inputs of the block suggest.
    Likely,
}

/// Ranks `filters` of `block`, on a thread for blocking work since both can be large.
async fn rank(block: Block, filters: Vec<BlockFilter>) -> SyncResult<Vec<Rank>> {
    let ranks = spawn_blocking(move || {
        let check = BlockFilterCheck::new(&block);
        let rank = |filter| {
            if check.refutes(filter) {
                Rank::Refuted
            } else if check.is_likely(filter) {
                Rank::Likely
            } else {
                Rank::Possible
            }
        };
        filters.iter().map(rank).collect()
    });
    ranks.await.map_err(|e| SyncError::InvalidState(format!("ranking filters: {e}")))
}

pub(super) struct FilterAudit<H, FH> {
    pub(super) header_storage: Arc<RwLock<H>>,
    pub(super) filter_header_storage: Arc<RwLock<FH>>,
    pub(super) network: Arc<dyn NetworkManager>,
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage> FilterAudit<H, FH> {
    /// Compares the filters `stored` from `from` to `to` with those of `peer`, up to the first
    /// wrong one on either side. Blocks can come from `others` too.
    pub(super) async fn check_peer(
        self,
        peer: SocketAddr,
        others: Vec<SocketAddr>,
        stored: Arc<RwLock<dyn FilterStorage>>,
        from: u32,
        to: u32,
    ) -> SyncResult<AuditOutcome> {
        let mut outcome = AuditOutcome::default();
        let Some(mut next) = self.first_difference(peer, from, to).await? else {
            return Ok(outcome);
        };
        outcome.checked = next.checked_sub(1).filter(|checked| *checked >= from);
        let mut sources: Vec<SocketAddr> = vec![peer];
        sources.extend(others);

        // Reads all filters, so only once.
        if next <= to && self.differs_only_below(peer, next, to, &stored).await? {
            outcome.checked = Some(to);
            return Ok(outcome);
        }
        let end = Instant::now() + CHECK_TIME;
        while next <= to && Instant::now() < end {
            let last = to.min(next + FILTER_HEADERS_BATCH_SIZE - 1);
            let Some((_, hashes)) = self.filter_hashes(peer, next, last).await? else {
                break;
            };
            let filters = stored.read().await.load_filters(next..last + 1).await?;
            for ((height, hash), filter) in (next..).zip(hashes).zip(filters) {
                let filter = BlockFilter::new(&filter);
                if hash != filter_hash(&filter) {
                    let is_settled = self
                        .settle_difference(peer, height, hash, &filter, &mut sources, &mut outcome)
                        .await?;
                    if !is_settled {
                        return Ok(outcome);
                    }
                }
                outcome.checked = Some(height);
                if outcome.differences >= MAX_DIFFERENCES {
                    return Ok(outcome);
                }
            }
            next = last + 1;
        }
        Ok(outcome)
    }

    /// Returns the lowest height from `from` on at which `peer` differs from the stored filter
    /// headers, or the one after `to`. `None` if it does not answer.
    async fn first_difference(
        &self,
        peer: SocketAddr,
        from: u32,
        to: u32,
    ) -> SyncResult<Option<u32>> {
        // A filter header commits to all filters below, so equal ones need no comparison.
        match self.agrees_at(peer, to).await? {
            None => return Ok(None),
            Some(true) => return Ok(Some(to + 1)),
            Some(false) => {}
        }
        let (mut low, mut high) = (from, to);
        // With another filter header below the lowest one, a peer differs at every height.
        if low < high {
            match self.agrees_at(peer, low).await? {
                None => return Ok(None),
                Some(true) => low += 1,
                Some(false) => high = low,
            }
        }
        while low < high {
            let middle = low + (high - low) / 2;
            match self.agrees_at(peer, middle).await? {
                None => return Ok(None),
                Some(true) => low = middle + 1,
                Some(false) => high = middle,
            }
        }
        Ok(Some(low))
    }

    /// Whether the filters of `peer` from `from` to `to` are those `stored`, so that its filter
    /// headers differ only because of one below.
    async fn differs_only_below(
        &self,
        peer: SocketAddr,
        from: u32,
        to: u32,
        stored: &RwLock<dyn FilterStorage>,
    ) -> SyncResult<bool> {
        let (Some((mut header, _)), Some((previous, hashes))) =
            (self.filter_hashes(peer, from, from).await?, self.filter_hashes(peer, to, to).await?)
        else {
            return Ok(false);
        };
        let mut next = from;
        while next <= to {
            let last = to.min(next + FILTER_HEADERS_BATCH_SIZE - 1);
            for filter in stored.read().await.load_filters(next..last + 1).await? {
                header = filter_hash(&BlockFilter::new(&filter)).filter_header(&header);
            }
            next = last + 1;
        }
        Ok(header == hashes[0].filter_header(&previous))
    }

    async fn agrees_at(&self, peer: SocketAddr, height: u32) -> SyncResult<Option<bool>> {
        let stored = self.stored(height).await?;
        let shown = self.filter_hashes(peer, height, height).await?;
        Ok(shown.map(|(previous, hashes)| hashes[0].filter_header(&previous) == stored))
    }

    /// Settles by the block at `height` which of the filter with `hash`, the one `peer` has, and
    /// `stored` is wrong. Returns whether neither is.
    async fn settle_difference(
        &self,
        peer: SocketAddr,
        height: u32,
        hash: FilterHash,
        stored: &BlockFilter,
        sources: &mut [SocketAddr],
        outcome: &mut AuditOutcome,
    ) -> SyncResult<bool> {
        let block_hash = self.block_hash(height).await?;
        let Some(filter) = self.filter(peer, height, block_hash, hash).await else {
            outcome.withheld.push(peer);
            return Ok(false);
        };
        let Some(block) = self.block(sources, block_hash).await else {
            return Ok(false);
        };
        let stored_hash = filter_hash(stored);
        let [shown, stored] = rank(block, vec![filter, stored.clone()]).await?[..] else {
            return Ok(false);
        };
        if shown > stored {
            let previous = self.stored_below(height).await?;
            outcome.correction = Some((height, hash.filter_header(&previous)));
            let backers = self.backers(sources, height, stored_hash).await;
            if stored == Rank::Refuted {
                outcome.wrong = backers;
            } else {
                outcome.outdone = backers;
            }
        } else if shown < stored && shown == Rank::Refuted {
            outcome.wrong.push(peer);
        } else {
            outcome.differences += 1;
            return Ok(true);
        }
        Ok(false)
    }

    /// Those of `peers` that have the filter with `hash` at `height`.
    async fn backers(
        &self,
        peers: &[SocketAddr],
        height: u32,
        hash: FilterHash,
    ) -> Vec<SocketAddr> {
        let backs = peers.iter().map(|&peer| async move {
            let shown = timeout(SHOW_TIME, self.filter_hashes(peer, height, height)).await;
            let (_, hashes) = shown.ok()?.ok()??;
            (hashes[0] == hash).then_some(peer)
        });
        join_all(backs).await.into_iter().flatten().collect()
    }

    /// Finds out whether the filter header stored at `height`, which a filter of `sender` does
    /// not match, is wrong: one of `peers` must have a filter for it, and none a better one.
    pub(super) async fn check_height(
        self,
        height: u32,
        sender: SocketAddr,
        peers: Vec<SocketAddr>,
    ) -> SyncResult<AuditOutcome> {
        let mut outcome = AuditOutcome::default();
        let previous = self.stored_below(height).await?;
        let stored = self.stored(height).await?;
        let block_hash = self.block_hash(height).await?;
        let audit = &self;
        let shown = peers.iter().map(|&peer| async move {
            let show = async {
                let (_, hashes) = audit.filter_hashes(peer, height, height).await.ok()??;
                Some((hashes[0], audit.filter(peer, height, block_hash, hashes[0]).await))
            };
            Some((peer, timeout(SHOW_TIME, show).await.ok()??))
        });
        let shown: Vec<_> = join_all(shown).await.into_iter().flatten().collect();
        let mut sources: Vec<SocketAddr> = shown.iter().map(|(peer, _)| *peer).collect();
        sources.sort_by_key(|peer| *peer != sender);
        let Some(block) = self.block(&mut sources, block_hash).await else {
            return Ok(outcome);
        };

        let is_stored = |hash: &FilterHash| hash.filter_header(&previous) == stored;
        let filters = shown.iter().filter_map(|(_, (_, filter))| filter.clone()).collect();
        let mut ranks = rank(block, filters).await?.into_iter();
        let ranked: Vec<_> = shown
            .iter()
            .map(|(peer, (hash, filter))| (*peer, hash, filter.as_ref().and_then(|_| ranks.next())))
            .collect();
        // Those that have the same filter, the best one, or the stored one among equals.
        let backers =
            |hash: &FilterHash| ranked.iter().filter(|(_, other, _)| *other == hash).count();
        let best = ranked
            .iter()
            .filter(|(_, _, rank)| rank.is_some_and(|rank| rank != Rank::Refuted))
            .max_by_key(|(_, hash, rank)| (*rank, is_stored(hash), backers(hash)));
        let Some((_, &best, _)) = best else {
            return Ok(outcome);
        };
        if is_stored(&best) {
            // Its peer can still leave it out of a batch.
            let mut filters = shown.iter().filter(|(_, (hash, _))| *hash == best);
            outcome.filter = filters
                .find_map(|(_, (_, filter))| filter.clone())
                .map(|filter| (block_hash, filter.content));
        } else {
            outcome.correction = Some((height, best.filter_header(&previous)));
        }
        for (peer, hash, rank) in &ranked {
            // Its filter did not match the filter header it has itself.
            if *rank == Some(Rank::Refuted) || (*peer == sender && is_stored(hash)) {
                outcome.wrong.push(*peer);
            } else if rank.is_none() {
                outcome.withheld.push(*peer);
            } else if is_stored(hash) && **hash != best {
                outcome.outdone.push(*peer);
            }
        }
        Ok(outcome)
    }

    async fn stored(&self, height: u32) -> SyncResult<FilterHeader> {
        let storage = self.filter_header_storage.read().await;
        storage.get_filter_header(height).await?.ok_or_else(|| missing("filter header", height))
    }

    /// The filter header stored below `height`.
    async fn stored_below(&self, height: u32) -> SyncResult<FilterHeader> {
        match height.checked_sub(1) {
            Some(below) => self.stored(below).await,
            None => Ok(FilterHeader::all_zeros()),
        }
    }

    async fn block_hash(&self, height: u32) -> SyncResult<BlockHash> {
        let header = self.header_storage.read().await.get_header(height).await?;
        header.map(|h| *h.hash()).ok_or_else(|| missing("block header", height))
    }

    /// The filter hashes `peer` has from `from` to `to`, and its filter header below them.
    async fn filter_hashes(
        &self,
        peer: SocketAddr,
        from: u32,
        to: u32,
    ) -> SyncResult<Option<(FilterHeader, Vec<FilterHash>)>> {
        let count = (to - from + 1) as usize;
        let request = GetCFHeaders {
            filter_type: 0,
            start_height: from,
            stop_hash: self.block_hash(to).await?,
        };
        let reply = self.network.ask(peer, NetworkMessage::GetCFHeaders(request), count).await;
        Ok(match reply {
            Some(NetworkMessage::CFHeaders(reply)) if reply.filter_hashes.len() == count => {
                Some((reply.previous_filter_header, reply.filter_hashes))
            }
            _ => None,
        })
    }

    /// The filter with `hash` that `peer` has for the block `block_hash` at `height`.
    async fn filter(
        &self,
        peer: SocketAddr,
        height: u32,
        block_hash: BlockHash,
        hash: FilterHash,
    ) -> Option<BlockFilter> {
        let request = NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: height,
            stop_hash: block_hash,
        });
        let NetworkMessage::CFilter(reply) = self.network.ask(peer, request, 1).await? else {
            return None;
        };
        let filter = BlockFilter::new(&reply.filter);
        (filter_hash(&filter) == hash).then_some(filter)
    }

    /// The block `hash`, from the first of `sources` that serves it. Those that do not are asked
    /// last the next time.
    async fn block(&self, sources: &mut [SocketAddr], hash: BlockHash) -> Option<Block> {
        for _ in 0..sources.len() {
            let request = NetworkMessage::GetData(vec![Inventory::Block(hash)]);
            if let Some(NetworkMessage::Block(block)) =
                self.network.ask(sources[0], request, 1).await
            {
                let hashed = HashedBlock::from(&block);
                if *hashed.hash() == hash && BlockValidator::new().validate(&hashed).is_ok() {
                    return Some(block);
                }
            }
            sources.rotate_left(1);
        }
        None
    }
}

fn filter_hash(filter: &BlockFilter) -> FilterHash {
    FilterHash::from_raw_hash(sha256d::Hash::hash(&filter.content))
}

fn missing(what: &str, height: u32) -> SyncError {
    SyncError::MissingDependency(format!("{what} at height {height}"))
}

#[cfg(test)]
mod tests {
    use dashcore::{PubkeyHash, ScriptBuf};
    use dashcore_hashes::hash160;
    use test_case::test_case;
    use tokio::time::sleep;

    use super::*;
    use crate::storage::{DiskStorageManager, StorageManager};
    use crate::test_utils::{filter_of, test_socket_address, MockNetworkManager, MockNode};
    use crate::types::HashedBlockHeader;

    const TIP: u32 = 40;

    fn script(height: u32) -> ScriptBuf {
        ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([height as u8 + 100; 20]))
    }

    fn honest() -> MockNode {
        MockNode::honest(TIP, script)
    }

    /// The honest node with a filter for block 20 that holds its outputs and `extra`, but not what
    /// its input spends.
    fn without_spent_script(extra: &[&[u8]]) -> MockNode {
        let node = honest();
        let block = &node.blocks[20];
        let outputs = block.txdata.iter().map(|tx| tx.output[0].script_pubkey.as_bytes());
        let held: Vec<&[u8]> = outputs.chain(extra.iter().copied()).collect();
        let filter = filter_of(block, &held);
        honest().with_filter(20, filter)
    }

    /// The honest node with one element too many in the filter for block 20.
    fn with_surplus() -> MockNode {
        let node = honest();
        let script_sig = node.blocks[20].txdata[1].input[0].script_sig.as_bytes();
        let key_hash = PubkeyHash::from_raw_hash(hash160::Hash::hash(&script_sig[73..]));
        let spent = ScriptBuf::new_p2pkh(&key_hash);
        without_spent_script(&[spent.as_bytes(), &[7; 30]])
    }

    /// A client that stored what `stored` says, connected to `peers`.
    async fn client(
        stored: &MockNode,
        peers: Vec<MockNode>,
    ) -> (
        FilterAudit<impl BlockHeaderStorage, impl FilterHeaderStorage>,
        Arc<RwLock<dyn FilterStorage>>,
    ) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let headers: Vec<_> = stored.headers().iter().map(HashedBlockHeader::from).collect();
        let header_storage = storage.block_headers();
        header_storage.write().await.store_headers_at_height(&headers, 0).await.unwrap();
        let filter_header_storage = storage.filter_headers();
        filter_header_storage
            .write()
            .await
            .store_filter_headers_at_height(&stored.filter_headers(), 0)
            .await
            .unwrap();
        let filters = storage.filters();
        for (height, filter) in (0..).zip(&stored.filters) {
            // Sync stops at the first filter no peer has.
            let Some(filter) = filter else {
                break;
            };
            filters.write().await.store_filter(height, &filter.content).await.unwrap();
        }
        let network = MockNetworkManager::new();
        network
            .answer_with(move |peer, request| {
                let peer = usize::from(peer.port() - test_socket_address(0).port());
                peers[peer].answer(request).pop()
            })
            .await;
        let audit = FilterAudit {
            header_storage,
            filter_header_storage,
            network: Arc::new(network),
        };
        (audit, filters)
    }

    /// Checks one peer of a client that stored what `stored` says, from `from` on.
    async fn check(stored: &MockNode, peer: MockNode, from: u32) -> AuditOutcome {
        let (audit, filters) = client(stored, vec![peer]).await;
        audit.check_peer(test_socket_address(0), vec![], filters, from, TIP).await.unwrap()
    }

    /// `right` is the height that gets the filter header the honest node has.
    fn corrected(right: u32) -> Option<(u32, FilterHeader)> {
        Some((right, honest().filter_headers()[right as usize]))
    }

    /// Whichever side lies about an output, one honest peer is enough to find it, whatever else
    /// differs below.
    #[test_case(honest().with_empty_filters_from(17), 17; "from there on")]
    #[test_case(honest().with_filter(23, BlockFilter::new(&[0])), 23; "at one block")]
    #[test_case(honest().with_empty_filters_from(0), 0; "from genesis")]
    #[test_case(with_surplus().with_empty_filters_from(30), 20; "above an unlikely filter")]
    #[tokio::test]
    async fn a_filter_that_lacks_an_output_is_found(liar: MockNode, first: u32) {
        let outcome = check(&liar, honest(), 0).await;
        assert_eq!(outcome.correction, corrected(first));
        assert!(outcome.wrong.is_empty());

        let outcome = check(&honest(), liar.clone(), 0).await;
        assert_eq!(outcome.correction, None);
        assert_eq!(outcome.wrong, [test_socket_address(0)]);
    }

    /// Whoever still has the stored filter that is found wrong is banned with it.
    #[tokio::test]
    async fn the_peers_with_the_wrong_stored_filter_are_found() {
        let liar = honest().with_empty_filters_from(17);
        let (audit, filters) = client(&liar, vec![honest(), liar.clone(), with_surplus()]).await;
        let [peer, others @ ..] = [0, 1, 2].map(test_socket_address);
        let outcome = audit.check_peer(peer, others.to_vec(), filters, 0, TIP).await.unwrap();
        assert_eq!((outcome.correction, outcome.wrong), (corrected(17), vec![others[0]]));
    }

    /// A peer with another filter header below the lowest block differs at every height, and still
    /// only a filter that lacks an output counts.
    #[tokio::test]
    async fn a_made_up_base_hides_nothing() {
        for (stored, peer) in
            [(honest().with_made_up_base(), honest()), (honest(), honest().with_made_up_base())]
        {
            let outcome = check(&stored, peer.clone(), 0).await;
            let nothing = AuditOutcome {
                checked: Some(TIP),
                ..AuditOutcome::default()
            };
            assert_eq!(outcome, nothing);
            let outcome = check(&stored.with_empty_filters_from(30), peer, 0).await;
            assert_eq!(outcome.checked, Some(29));
            assert_eq!(outcome.correction.unwrap().0, 30);
        }
    }

    /// If only the filter header below the lowest block differs, no filter hashes are compared.
    #[tokio::test]
    async fn a_difference_below_costs_little() {
        let (audit, filters) = client(&honest(), vec![]).await;
        let network = MockNetworkManager::new();
        let node = honest().with_made_up_base();
        network
            .answer_with(move |_, request| {
                if let NetworkMessage::GetCFHeaders(get) = request {
                    let block = &honest().blocks[get.start_height as usize];
                    assert_eq!(block.block_hash(), get.stop_hash, "one hash at a time");
                }
                node.answer(request).pop()
            })
            .await;
        let audit = FilterAudit {
            network: Arc::new(network),
            ..audit
        };
        let outcome =
            audit.check_peer(test_socket_address(0), vec![], filters, 0, TIP).await.unwrap();
        assert_eq!(outcome.checked, Some(TIP));
    }

    /// However long it takes to read the stored filters, the first difference is looked into.
    #[tokio::test(start_paused = true)]
    async fn a_slow_storage_does_not_use_up_the_check() {
        let (audit, filters) = client(&with_surplus(), vec![honest()]).await;
        let held = Arc::clone(&filters);
        let writing = held.write_owned().await;
        tokio::spawn(async move {
            sleep(CHECK_TIME * 2).await;
            drop(writing);
        });
        let outcome =
            audit.check_peer(test_socket_address(0), vec![], filters, 0, TIP).await.unwrap();
        assert_eq!(outcome.correction, corrected(20));
    }

    /// What an input spends is not proven, so a filter without it, or with an element too many, is
    /// replaced by the one the inputs suggest but costs its peer nothing.
    #[test_case(without_spent_script(&[]); "without what the input spends")]
    #[test_case(with_surplus(); "with a surplus element")]
    #[tokio::test]
    async fn an_unlikely_filter_is_not_punished(unlikely: MockNode) {
        assert_eq!(check(&unlikely, honest(), 0).await.correction, corrected(20));

        let kept = check(&honest(), unlikely, 0).await;
        let nothing = AuditOutcome {
            checked: Some(TIP),
            differences: 1,
            ..AuditOutcome::default()
        };
        assert_eq!(kept, nothing);
    }

    /// A check goes on from where the one before ended, and one with too many differences ends.
    #[tokio::test]
    async fn a_check_ends_after_some_differences() {
        let mut peer = honest();
        for height in 1..=TIP as usize {
            let block = &honest().blocks[height];
            let mut held: Vec<&[u8]> =
                block.txdata.iter().map(|tx| tx.output[0].script_pubkey.as_bytes()).collect();
            held.push(&[7; 30]);
            peer = peer.with_filter(height, filter_of(block, &held));
        }
        let first = check(&honest(), peer.clone(), 0).await;
        assert_eq!((first.checked, first.differences), (Some(20), MAX_DIFFERENCES));
        let second = check(&honest(), peer, 21).await;
        assert_eq!((second.checked, second.differences), (Some(TIP), TIP - 20));
    }

    /// A peer that claims a filter it does not show has not been checked past it.
    #[tokio::test]
    async fn a_filter_that_is_not_shown_ends_the_check() {
        let outcome = check(&honest(), honest().with_made_up_hash(20), 0).await;
        let withheld = AuditOutcome {
            checked: Some(19),
            withheld: vec![test_socket_address(0)],
            ..AuditOutcome::default()
        };
        assert_eq!(outcome, withheld);
    }

    /// A filter did not match the stored filter header of block 20. That one stays only if a peer
    /// shows a filter for it that is no worse.
    #[test_case(honest(), vec![honest(), with_surplus()], None, &[], &[]; "a surplus element")]
    #[test_case(honest(), vec![honest(), honest()], None, &[1], &[]; "a peer against its own")]
    #[test_case(
        honest().with_made_up_hash(20),
        vec![honest().with_made_up_hash(20), honest()],
        Some(20), &[], &[0];
        "a filter header without a filter"
    )]
    #[test_case(
        honest().with_empty_filters_from(20),
        vec![honest().with_empty_filters_from(20), honest()],
        Some(20), &[0], &[];
        "a filter that lacks an output"
    )]
    #[test_case(with_surplus(), vec![with_surplus(), honest()], Some(20), &[], &[]; "the likely one")]
    #[test_case(
        with_surplus(),
        vec![with_surplus(), without_spent_script(&[]), without_spent_script(&[])],
        None, &[], &[];
        "the stored one among equals"
    )]
    #[tokio::test]
    async fn a_mismatch_is_settled_by_the_block(
        stored: MockNode,
        peers: Vec<MockNode>,
        right: Option<u32>,
        wrong: &[u8],
        withheld: &[u8],
    ) {
        let addresses: Vec<_> = (0..peers.len() as u8).map(test_socket_address).collect();
        let (audit, _) = client(&stored, peers).await;
        let outcome = audit.check_height(20, addresses[1], addresses.clone()).await.unwrap();

        let peers = |ids: &[u8]| ids.iter().map(|id| test_socket_address(*id)).collect::<Vec<_>>();
        assert_eq!(outcome.correction, right.and_then(corrected));
        assert_eq!((outcome.wrong, outcome.withheld), (peers(wrong), peers(withheld)));
    }
}
