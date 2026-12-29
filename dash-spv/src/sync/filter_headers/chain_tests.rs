//! The filter-headers manager as a chain subscriber (PLAN-r0 §2.5, PLAN-r1 §4.3), against a
//! chain host on its store.

use std::sync::Arc;
use std::time::Duration;

use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::CFHeaders;
use dashcore_hashes::sha256d;

use super::FilterHeadersManager;
use crate::client::chain::tests::host::{core_hash, moved, resync, Host};
use crate::client::chain::{ChainSub, ResyncWhy, SubItem, SubKind};
use crate::network::NetworkManager;
use crate::storage::{
    BlockHeaderStorage, FilterHeaderStorage, PersistentBlockHeaderStorage,
    PersistentFilterHeaderStorage, StorageManager,
};
use crate::sync::progress::ProgressPercentage;
use crate::sync::{SyncEvent, SyncManager};
use crate::test_utils::MockNetworkManager;

type Manager = FilterHeadersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage>;

/// A filter-headers manager on a host's store, following a subscriber of its chain, with a
/// peer that answers each request from the block hashes.
struct Run {
    host: Host,
    manager: Manager,
    sub: ChainSub,
    mock: Arc<MockNetworkManager>,
    capped: crate::network::Subscription,
}

impl Run {
    /// The manager has taken its first `Resync` and stored the anchor's filter header.
    async fn new() -> Run {
        let host = Host::new().await;
        Self::on(host).await
    }

    async fn on(host: Host) -> Run {
        let mut manager =
            FilterHeadersManager::new(host.storage.block_headers(), host.storage.filter_headers())
                .await
                .unwrap()
                .with_chain(Some(host.subscribe(SubKind::FilterHeaders)));
        let sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let capped = manager.subscription(&network).await.unwrap();
        let mut run = Run {
            host,
            manager,
            sub,
            mock,
            capped,
        };
        let start = resync(&mut run.sub, ResyncWhy::Start).await;
        run.handle(start).await;
        run.answer_all().await;
        run
    }

    async fn handle(&mut self, item: SubItem) {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.handle_chain_item(item, &network).await.unwrap();
    }

    /// The `GetCFHeaders` sent since the last call, as `(start, stop height)`.
    async fn requests(&self) -> Vec<(u32, u32)> {
        let headers = self.host.storage.block_headers();
        let mut out = Vec::new();
        for msg in self.mock.sent_messages().await {
            if let NetworkMessage::GetCFHeaders(get) = msg {
                let stop = headers.read().await.get_header_height_by_hash(&get.stop_hash).await;
                out.push((get.start_height, stop.unwrap().expect("a stop on the chain")));
            }
        }
        self.mock.clear_sent().await;
        out
    }

    /// The `GetCFHeaders` sent since the last call, as `(start, stop hash)`.
    async fn asked(&self) -> Vec<(u32, dashcore::BlockHash)> {
        let sent = self.mock.sent_messages().await;
        self.mock.clear_sent().await;
        let asked = sent.into_iter().filter_map(|msg| match msg {
            NetworkMessage::GetCFHeaders(get) => Some((get.start_height, get.stop_hash)),
            _ => None,
        });
        asked.collect()
    }

    /// Answers every request until none is left: each block's filter hash is its hash's.
    async fn answer_all(&mut self) {
        loop {
            let requests = self.requests().await;
            if requests.is_empty() {
                return;
            }
            for (start, stop) in requests {
                let answer = self.answer(start, stop).await;
                let network: Arc<dyn NetworkManager> = self.mock.clone();
                let item = self.mock.capped_reply(&mut self.capped, answer).await;
                self.manager.handle_capped(item, &network).await.unwrap();
            }
        }
    }

    async fn answer(&self, start: u32, stop: u32) -> NetworkMessage {
        let headers = self.host.storage.block_headers();
        let headers = headers.read().await;
        let mut filter_hashes = Vec::new();
        let mut stop_hash = None;
        for height in start..=stop {
            let hash = *headers.get_header(height).await.unwrap().unwrap().hash();
            filter_hashes
                .push(FilterHash::from_raw_hash(sha256d::Hash::hash(&hash.to_byte_array())));
            stop_hash = Some(hash);
        }
        let stored = self.filter_headers().await;
        let previous_filter_header =
            stored.get_filter_header(start - 1).await.unwrap().unwrap_or(FilterHeader::all_zeros());
        NetworkMessage::CFHeaders(CFHeaders {
            filter_type: 0,
            stop_hash: stop_hash.unwrap(),
            previous_filter_header,
            filter_hashes,
        })
    }

    async fn filter_headers(
        &self,
    ) -> tokio::sync::RwLockReadGuard<'_, PersistentFilterHeaderStorage> {
        // The manager's storage is the host storage's, so this is the same table.
        self.manager.filter_header_storage.read().await
    }

    /// The stored filter headers, from the anchor's parent up.
    async fn stored(&self) -> Vec<FilterHeader> {
        let stored = self.filter_headers().await;
        let tip = stored.get_filter_tip_height().await.unwrap().unwrap();
        let from = Host::anchor_height() - 1;
        stored.load_filter_headers(from..tip + 1).await.unwrap()
    }

    async fn tip(&self) -> Option<u32> {
        self.filter_headers().await.get_filter_tip_height().await.unwrap()
    }

    /// No item is waiting on the subscriber.
    async fn quiet(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(200), self.sub.next()).await;
        assert!(next.is_err(), "{next:?}");
    }
}

/// PLAN-r0 §2.5: a `Reorg` truncates the filter headers above the fork and requests them again
/// from there, on the new branch.
#[tokio::test]
async fn filter_headers_reorg_truncates_above_the_fork_and_requests_from_it() {
    let mut run = Run::new().await;
    let anchor = Host::anchor_height();
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.answer_all().await;
    assert_eq!(run.tip().await, Some(anchor + 10));

    let b = run.host.branch(&a, 4, 8, 2).await;
    let reorg = moved(&mut run.sub, &b[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    assert_eq!(run.tip().await, Some(anchor + 4), "truncated at the fork");
    assert_eq!(run.requests().await, [(anchor + 5, anchor + 12)]);
    assert_eq!(run.manager.progress.current_height(), anchor + 4);
}

/// PLAN-r1 §4.3: a subscriber whose feed is closed across a reorg gets one `Resync`, at the
/// latest tip; it truncates at its locator's fork and ends where a straight run ends.
#[tokio::test]
async fn lagging_filter_headers_resyncs_once_and_matches_a_straight_run() {
    let anchor = Host::anchor_height();
    let mut runs = Vec::new();
    for lag in [false, true] {
        let mut run = Run::new().await;
        let a = run.host.chain(10, 1).await;
        let advanced = moved(&mut run.sub, &a[9], None).await;
        run.handle(advanced).await;
        run.answer_all().await;
        if lag {
            run.host.lag(SubKind::FilterHeaders);
        }
        let b = run.host.branch(&a, 4, 8, 2).await;
        let next = match lag {
            true => resync(&mut run.sub, ResyncWhy::Lag).await,
            false => moved(&mut run.sub, &b[7], Some(anchor + 4)).await,
        };
        run.handle(next).await;
        assert_eq!(run.tip().await, Some(anchor + 4), "lagged: {lag}");
        run.answer_all().await;
        run.quiet().await;
        assert_eq!(run.tip().await, Some(anchor + 12));
        let last = run.host.storage.block_headers().read().await.get_tip().await.unwrap();
        assert_eq!(*last.hash(), core_hash(&b[7]));
        runs.push((run.stored().await, run.manager.progress.current_height()));
    }
    assert_eq!(runs[0], runs[1]);
}

/// A manager made on a store whose filter headers are on the chain resumes above them at
/// its first `Resync`: nothing is truncated or requested again.
#[tokio::test]
async fn filter_headers_resume_at_open_from_their_locator() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.answer_all().await;
    let before = run.stored().await;
    let more = run.host.branch(&a, 10, 2, 1).await;

    drop(run.sub);
    let mut reopened = Run::on(run.host).await;
    assert_eq!(reopened.stored().await[..before.len()], before[..]);
    assert_eq!(reopened.tip().await, Some(anchor + 12));
    let last = reopened.host.storage.block_headers().read().await.get_tip().await.unwrap();
    assert_eq!(*last.hash(), core_hash(&more[1]));
    reopened.quiet().await;
}

/// F2: a reorg between the batch's stop-hash read and its write. The write, re-checked under
/// the store's lease, stores none of the old branch's rows, and the pipeline is planned again
/// from the stored tip (G2); the reorg's notice then completes the filter headers on the new
/// branch. The chain's
/// write runs while the filter-header write lock is held: it never waits on it.
#[tokio::test]
async fn a_batch_whose_stop_leaves_the_chain_before_its_write_stores_nothing() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.answer_all().await;
    let more = run.host.branch(&a, 10, 4, 1).await;
    let advanced = moved(&mut run.sub, &more[3], None).await;
    run.handle(advanced).await;
    assert_eq!(run.requests().await, [(anchor + 11, anchor + 14)]);
    let old = run.answer(anchor + 11, anchor + 14).await;
    let x = [&a[..], &more[..]].concat();

    let lock = Arc::clone(&run.manager.filter_header_storage);
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let item = run.mock.capped_reply(&mut run.capped, old).await;
    let y = {
        let guard = lock.write().await;
        let deliver = run.manager.handle_capped(item, &network);
        tokio::pin!(deliver);
        let parked = tokio::time::timeout(Duration::from_millis(500), &mut deliver).await;
        assert!(parked.is_err(), "the batch waits on the write lock");
        let y = run.host.branch(&x, 12, 6, 2).await;
        drop(guard);
        deliver.await.unwrap();
        y
    };
    assert_eq!(run.tip().await, Some(anchor + 10), "no row of the old branch");
    assert_eq!(run.requests().await, [(anchor + 11, anchor + 18)], "planned on the new branch");

    let answer = run.answer(anchor + 11, anchor + 18).await;
    let reorg = moved(&mut run.sub, &y[5], Some(anchor + 12)).await;
    run.handle(reorg).await;
    let item = run.mock.capped_reply(&mut run.capped, answer).await;
    run.manager.handle_capped(item, &network).await.unwrap();
    run.answer_all().await;
    run.quiet().await;
    assert_eq!(run.tip().await, Some(anchor + 18));
    let last = run.host.storage.block_headers().read().await.get_tip().await.unwrap();
    assert_eq!(*last.hash(), core_hash(&y[5]));
    assert_eq!(run.manager.frontier, Some(core_hash(&y[5])));
}

/// G2: a batch in flight whose stop leaves the chain in a reorg folded into `Advanced` is
/// refused once, and the pipeline is planned again from the stored tip on the new branch; the
/// filter headers complete there, and the old stop is never asked for again.
#[tokio::test]
async fn a_batch_in_flight_whose_stop_leaves_the_chain_in_a_fold_is_planned_again() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.answer_all().await;
    let more = run.host.branch(&a, 10, 4, 1).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.handle_new_headers(anchor + 14, &network).await.unwrap();
    assert_eq!(run.asked().await, [(anchor + 11, core_hash(&more[3]))]);
    let old = run.answer(anchor + 11, anchor + 14).await;
    let x = [&a[..], &more[..]].concat();
    let y = run.host.branch(&x, 12, 6, 2).await;
    let folded = moved(&mut run.sub, &y[5], None).await;
    run.handle(folded).await;
    assert_eq!(run.asked().await, [(anchor + 15, core_hash(&y[5]))]);
    let tail = run.answer(anchor + 15, anchor + 18).await;

    let item = run.mock.capped_reply(&mut run.capped, old).await;
    run.manager.handle_capped(item, &network).await.unwrap();
    assert_eq!(run.tip().await, Some(anchor + 10), "refused");
    assert!(run.asked().await.is_empty(), "the previous send still has this stop on the wire");
    let item = run.mock.capped_reply(&mut run.capped, tail).await;
    run.manager.handle_capped(item, &network).await.unwrap();
    assert_eq!(run.asked().await, [(anchor + 11, core_hash(&y[5]))], "planned again on y");
    let answer = run.answer(anchor + 11, anchor + 18).await;
    let item = run.mock.capped_reply(&mut run.capped, answer).await;
    run.manager.handle_capped(item, &network).await.unwrap();
    assert!(run.asked().await.is_empty(), "nothing asked again");
    assert_eq!(run.tip().await, Some(anchor + 18));
    assert_eq!(run.manager.frontier, Some(core_hash(&y[5])));
}

/// Q10: a generation replaced at a lower anchor. Its `BlockHeadersStored`, taken before the
/// generation's `Resync`, reports a tip below the manager's, which follows it down; the
/// `Resync` and the new generation's headers then complete the filter headers on it.
#[tokio::test]
async fn filter_headers_follow_a_lower_tip_across_a_generation() {
    let anchor = Host::anchor_height();
    let mut run = Run::on(Host::replaceable().await).await;
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.answer_all().await;
    assert_eq!(run.manager.progress.block_header_tip_height(), anchor + 10);

    run.host.replace().await;
    let lower = run.host.storage.block_headers().read().await.get_tip_height().await.unwrap();
    assert!(lower < anchor, "{lower}");
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let stored = SyncEvent::BlockHeadersStored {
        tip_height: lower,
    };
    run.manager.handle_sync_event(&stored, &network).await.unwrap();
    assert_eq!(run.manager.progress.block_header_tip_height(), lower);
    assert!(run.manager.progress.current_height() <= lower);

    let next = resync(&mut run.sub, ResyncWhy::Generation).await;
    run.handle(next).await;
    run.answer_all().await;
    assert_eq!(run.tip().await, Some(lower));
    assert_eq!(run.manager.progress.current_height(), lower);
}
