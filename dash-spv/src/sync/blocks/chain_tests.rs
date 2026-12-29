//! The blocks manager as a chain subscriber (PLAN-r0 §2.5, PLAN-r1 §4.3), against a chain
//! host on its store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use dash_consensus::Header;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::Block;
use key_wallet_manager::test_utils::{MockWallet, MOCK_WALLET_ID};
use key_wallet_manager::FilterMatchKey;
use tokio::sync::RwLock;

pub(in crate::sync) use super::manager::tests::{manager_errors, reapply_round};
use super::BlocksManager;
use crate::bridge::headers::header_from_base;
use crate::client::chain::tests::host::{core_hash, moved, resync, Host};
use crate::client::chain::{ChainSub, ResyncWhy, SubItem, SubKind};
use crate::network::{NetworkManager, RequestKey, Subscription};
use crate::storage::{
    BlockStorage, PersistentBlockHeaderStorage, PersistentBlockStorage, StorageManager,
};
use crate::sync::{SyncEvent, SyncManager, SyncManagerProgress};
use crate::test_utils::MockNetworkManager;
use crate::types::HashedBlock;

type Manager = BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, MockWallet>;

/// A blocks manager on a host's store, following a subscriber of its chain.
struct Run {
    host: Host,
    manager: Manager,
    sub: ChainSub,
    inbound: Subscription,
    cancelled: Vec<dashcore::BlockHash>,
    mock: Arc<MockNetworkManager>,
}

impl Run {
    /// The manager has taken its first `Resync`.
    async fn new() -> Run {
        let host = Host::new().await;
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let mut manager =
            BlocksManager::new(wallet, host.storage.block_headers(), host.storage.blocks())
                .await
                .with_chain(Some((host.subscribe(SubKind::Blocks), Default::default())));
        let sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let inbound = manager.subscription(&network).await.unwrap();
        let mut run = Run {
            host,
            manager,
            sub,
            mock,
            inbound,
            cancelled: Vec::new(),
        };
        let start = resync(&mut run.sub, ResyncWhy::Start).await;
        run.handle(start).await;
        run
    }

    async fn handle(&mut self, item: SubItem) {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        let live: Vec<_> = self
            .manager
            .pipeline
            .hashes()
            .into_iter()
            .filter(|h| self.manager.pipeline.requests.id(&RequestKey::Block(*h)).is_some())
            .collect();
        let before = self.mock.capped_requests_in_play();
        self.manager.handle_chain_item(item, &network).await.unwrap();
        let gone: Vec<_> = live
            .into_iter()
            .filter(|h| self.manager.pipeline.requests.id(&RequestKey::Block(*h)).is_none())
            .collect();
        assert_eq!(before - self.mock.capped_requests_in_play(), gone.len());
        self.cancelled.extend(gone);
    }

    /// Filters matched the blocks of `headers`, the first one above the anchor.
    async fn need(&mut self, headers: &[Header]) {
        self.need_at(Host::anchor_height() + 1, headers).await;
    }

    /// Filters matched the blocks of `headers`, the first one at `first`.
    async fn need_at(&mut self, first: u32, headers: &[Header]) {
        let blocks = headers.iter().enumerate().map(|(i, h)| {
            (FilterMatchKey::new(first + i as u32, core_hash(h)), BTreeSet::from([MOCK_WALLET_ID]))
        });
        let needed = SyncEvent::BlocksNeeded {
            blocks: blocks.collect::<BTreeMap<_, _>>(),
            scan: 0,
        };
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.handle_sync_event(&needed, &network).await.unwrap();
    }

    /// The blocks of `headers` arrive, and those ready are applied in height order.
    async fn take_in(&mut self, headers: &[Header]) {
        for h in headers {
            assert!(self.manager.pipeline.receive_block(&block(h)), "a wanted block");
        }
        self.manager.process_buffered_blocks().await.unwrap();
    }

    /// The blocks released to the broker, sorted.
    async fn released(&self) -> Vec<dashcore::BlockHash> {
        let mut released = self.cancelled.clone();
        released.sort();
        released
    }

    async fn quiet(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(200), self.sub.next()).await;
        assert!(next.is_err(), "{next:?}");
    }
}

/// `h`'s block, with no transaction.
fn block(h: &Header) -> HashedBlock {
    HashedBlock::from(&Block {
        header: header_from_base(h.raw()),
        txdata: vec![],
    })
}

/// Apply through the blocks manager and let the caller choose when to deliver its event.
pub(in crate::sync) async fn apply_for_filters<W: key_wallet_manager::WalletInterface>(
    host: &Host,
    wallet: Arc<RwLock<W>>,
    applied: crate::sync::AppliedBlocks,
    header: &Header,
    height: u32,
    id: key_wallet_manager::WalletId,
) -> SyncEvent {
    apply_txs_for_filters(host, wallet, applied, header, vec![], height, id).await
}

/// [`apply_for_filters`] for a block holding `txdata`.
pub(in crate::sync) async fn apply_txs_for_filters<W: key_wallet_manager::WalletInterface>(
    host: &Host,
    wallet: Arc<RwLock<W>>,
    applied: crate::sync::AppliedBlocks,
    header: &Header,
    txdata: Vec<dashcore::Transaction>,
    height: u32,
    id: key_wallet_manager::WalletId,
) -> SyncEvent {
    let mut blocks =
        receive_txs_for_filters(host, wallet, applied, header, txdata, height, id).await;
    apply_received(&mut blocks).await
}

/// BL-1191: [`apply_txs_for_filters`] up to the block's arrival: asked for `id` and received,
/// not yet applied, so the caller can change the wallets first.
pub(in crate::sync) async fn receive_txs_for_filters<W: key_wallet_manager::WalletInterface>(
    host: &Host,
    wallet: Arc<RwLock<W>>,
    applied: crate::sync::AppliedBlocks,
    header: &Header,
    txdata: Vec<dashcore::Transaction>,
    height: u32,
    id: key_wallet_manager::WalletId,
) -> BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, W> {
    let mut blocks =
        BlocksManager::new(wallet, host.storage.block_headers(), host.storage.blocks())
            .await
            .with_chain(Some((host.subscribe(SubKind::Blocks), applied)));
    blocks
        .pipeline
        .queue([(FilterMatchKey::new(height, core_hash(header)), BTreeSet::from([id]))], u64::MAX);
    let block = Block {
        header: header_from_base(header.raw()),
        txdata,
    };
    assert!(blocks.pipeline.receive_block(&HashedBlock::from(&block)));
    blocks
}

/// BL-1212: `header`'s block holding `txdata` received by `blocks`, which wants it.
pub(in crate::sync) fn receive_for_filters<W: key_wallet_manager::WalletInterface>(
    blocks: &mut BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, W>,
    header: &Header,
    txdata: Vec<dashcore::Transaction>,
) {
    let block = Block {
        header: header_from_base(header.raw()),
        txdata,
    };
    assert!(blocks.pipeline.receive_block(&HashedBlock::from(&block)));
}

/// BL-1191: the rest of [`apply_txs_for_filters`]: the blocks `blocks` received are applied, and
/// their `BlockProcessed` returned.
pub(in crate::sync) async fn apply_received<W: key_wallet_manager::WalletInterface>(
    blocks: &mut BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, W>,
) -> SyncEvent {
    let events = blocks.process_buffered_blocks().await.unwrap();
    events.into_iter().find(|event| matches!(event, SyncEvent::BlockProcessed { .. })).unwrap()
}

fn sorted(headers: &[Header]) -> Vec<dashcore::BlockHash> {
    let mut hashes: Vec<_> = headers.iter().map(core_hash).collect();
    hashes.sort();
    hashes
}

/// PLAN-r1 §4.3: a blocks subscriber whose feed is closed across a reorg gets one `Resync`;
/// it drops what it holds above the fork, releases the requests in flight there, and ends
/// where a straight run ends.
#[tokio::test]
async fn lagging_blocks_resyncs_once_and_matches_a_straight_run() {
    let anchor = Host::anchor_height();
    let mut runs = Vec::new();
    for lag in [false, true] {
        let mut run = Run::new().await;
        let a = run.host.chain(10, 1).await;
        let advanced = moved(&mut run.sub, &a[9], None).await;
        run.handle(advanced).await;
        run.need(&a).await;
        run.take_in(&a[..8]).await;
        assert_eq!(run.manager.progress.last_processed(), anchor + 8);
        for height in [anchor + 2, anchor + 8] {
            let block = HashedBlock::dummy(height, vec![]);
            run.manager.block_storage.write().await.store_block(height, block).await.unwrap();
        }

        if lag {
            run.host.lag(SubKind::Blocks);
        }
        let b = run.host.branch(&a, 4, 8, 2).await;
        let next = match lag {
            true => resync(&mut run.sub, ResyncWhy::Lag).await,
            false => moved(&mut run.sub, &b[7], Some(anchor + 4)).await,
        };
        run.handle(next).await;
        run.quiet().await;

        let released = run.released().await;
        assert_eq!(released, sorted(&a[8..]), "lagged: {lag}");
        assert!(run.manager.pipeline.is_complete(), "lagged: {lag}");
        assert_eq!(run.manager.progress.last_processed(), anchor + 4);
        assert_eq!(run.manager.frontier, Some(core_hash(&a[3])));
        let blocks = run.manager.block_storage.read().await;
        let mut stored = Vec::new();
        for height in anchor + 1..=anchor + 12 {
            if blocks.load_block(height).await.unwrap().is_some() {
                stored.push(height);
            }
        }
        assert_eq!(stored, [anchor + 2], "lagged: {lag}");
        drop(blocks);
        runs.push((released, format!("{:?}", run.manager.pipeline), stored));
    }
    assert_eq!(runs[0], runs[1]);
}

/// F1 case A: a reorg above the last notice the manager handled arrives folded into
/// `Advanced`; the block it applied past that notice, on the old branch, still drops what it
/// holds above the fork.
#[tokio::test]
async fn blocks_rewind_on_a_reorg_folded_into_advanced() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let advanced = moved(&mut run.sub, &a[3], None).await;
    run.handle(advanced).await;
    let more = run.host.branch(&a, 4, 6, 1).await;
    let x = [&a[..], &more[..]].concat();
    run.need(&x).await;
    run.take_in(&x[..8]).await;
    let b = run.host.branch(&x, 6, 8, 2).await;
    let folded = moved(&mut run.sub, &b[7], None).await;
    run.handle(folded).await;
    assert_eq!(run.released().await, sorted(&x[8..]));
    assert!(run.manager.pipeline.is_complete());
    assert_eq!(run.manager.progress.last_processed(), anchor + 6);
}

/// A rewind keeps the blocks queued or downloaded at or below the fork: they are applied once
/// the lower ones arrive. Those above it go, and their requests are released.
#[tokio::test]
async fn blocks_at_or_below_the_fork_stay() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(10, 1).await;
    let advanced = moved(&mut run.sub, &a[9], None).await;
    run.handle(advanced).await;
    run.need(&a[..]).await;
    run.take_in(&a[3..4]).await;
    run.take_in(&a[6..7]).await;
    assert_eq!(run.manager.progress.last_processed(), 0, "waiting for the lower blocks");

    let b = run.host.branch(&a, 4, 8, 2).await;
    let reorg = moved(&mut run.sub, &b[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    let mut above = a[4..].to_vec();
    above.remove(2);
    assert_eq!(run.released().await, sorted(&above), "the declared blocks above the fork");
    assert!(!run.manager.pipeline.is_complete());

    run.take_in(&a[..3]).await;
    assert_eq!(run.manager.progress.last_processed(), anchor + 4);
    assert!(run.manager.pipeline.is_complete());
}

/// G1: a reorg folded into `Advanced` while blocks of the old branch are queued or downloaded,
/// none applied: the frontier covers them, so they are dropped, their requests released, and
/// the frontier rewinds to the fork.
#[tokio::test]
async fn blocks_queued_on_the_old_branch_rewind_on_a_folded_reorg() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let advanced = moved(&mut run.sub, &a[3], None).await;
    run.handle(advanced).await;
    let more = run.host.branch(&a, 4, 4, 1).await;
    let x = [&a[..], &more[..]].concat();
    run.need(&x).await;
    run.take_in(&a).await;
    run.take_in(&x[5..6]).await;
    assert_eq!(run.manager.progress.last_processed(), anchor + 4, "x[4] is still queued");

    let y = run.host.branch(&a, 4, 6, 2).await;
    let folded = moved(&mut run.sub, &y[5], None).await;
    run.handle(folded).await;
    let mut declared = more.clone();
    declared.remove(1);
    assert_eq!(run.released().await, sorted(&declared));
    assert!(run.manager.pipeline.is_complete());
    assert_eq!(run.manager.progress.last_processed(), anchor + 4);
    assert_eq!(run.manager.frontier, Some(core_hash(&a[3])));
}

/// H1: a block of the new branch queued above, or beside, a block of the old one before a
/// folded reorg. The old block still rewinds the manager to the fork, and is dropped and its
/// request released; the new one stays.
async fn new_branch_block_queued_with_an_old_one(same_height: bool) {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let advanced = moved(&mut run.sub, &a[3], None).await;
    run.handle(advanced).await;
    run.need(&a).await;
    run.take_in(&a).await;
    let x = run.host.branch(&a, 4, 2, 1).await;
    run.need_at(anchor + 6, &x[1..]).await;
    let y = run.host.branch(&a, 4, 6, 2).await;
    let i = 3 - 2 * usize::from(same_height);
    run.need_at(anchor + 5 + i as u32, &y[i..=i]).await;
    let folded = moved(&mut run.sub, &y[5], None).await;
    run.handle(folded).await;
    assert_eq!(run.released().await, [core_hash(&x[1])], "same height: {same_height}");
    assert_eq!(run.manager.pipeline.hashes(), [core_hash(&y[i])]);
    assert_eq!(run.manager.progress.last_processed(), anchor + 4);
    assert_eq!(run.manager.frontier, Some(core_hash(&a[3])));
}

#[tokio::test]
async fn a_new_branch_block_queued_above_an_old_one_still_rewinds() {
    new_branch_block_queued_with_an_old_one(false).await;
}

#[tokio::test]
async fn a_new_branch_block_queued_beside_an_old_one_still_rewinds() {
    new_branch_block_queued_with_an_old_one(true).await;
}

/// H1: a block of the new branch applied after one of the old branch, before a folded reorg:
/// the frontier stays on the old block, so the manager still rewinds to the fork.
#[tokio::test]
async fn a_new_branch_block_applied_after_an_old_one_still_rewinds() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let advanced = moved(&mut run.sub, &a[3], None).await;
    run.handle(advanced).await;
    let x = run.host.branch(&a, 4, 2, 1).await;
    run.need_at(anchor + 5, &x[..1]).await;
    run.take_in(&x[..1]).await;
    let y = run.host.branch(&a, 4, 6, 2).await;
    run.need_at(anchor + 7, &y[2..3]).await;
    run.take_in(&y[2..3]).await;
    assert_eq!(run.manager.progress.last_processed(), anchor + 7);
    let folded = moved(&mut run.sub, &y[5], None).await;
    run.handle(folded).await;
    assert_eq!(run.manager.progress.last_processed(), anchor + 4);
    assert_eq!(run.manager.frontier, Some(core_hash(&a[3])));
}

/// D7(a): blocks of an old branch queued when a `Resync` finds no fork, with no frontier and
/// no stored block, are dropped and their requests released.
#[tokio::test]
async fn old_branch_blocks_queued_at_a_resync_with_no_fork_are_dropped() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    run.host.lag(SubKind::Blocks);
    let x = run.host.branch(&a, 4, 2, 1).await;
    run.need_at(anchor + 5, &x).await;
    run.host.branch(&a, 4, 4, 2).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await;
    assert_eq!(run.released().await, sorted(&x));
    assert!(run.manager.pipeline.is_complete());
}

/// D7(b): a block of an old branch, downloaded while a lower one is awaited, is not applied
/// once the stored chain has left them, before the manager takes the reorg; nor is the lower.
#[tokio::test]
async fn downloaded_old_branch_blocks_are_not_applied_after_the_reorg() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let x = run.host.branch(&a, 4, 2, 1).await;
    run.need_at(anchor + 5, &x).await;
    run.take_in(&x[1..]).await;
    run.host.branch(&a, 4, 4, 2).await;
    run.take_in(&x[..1]).await;
    let processed = run.manager.wallet.read().await.processed_blocks();
    assert!(processed.lock().await.is_empty(), "{:?}", processed.lock().await);
    assert!(run.manager.pipeline.is_complete());
    assert_eq!(run.manager.progress.last_processed(), 0);
}

/// M1: a late block of the old branch, downloaded at the height of a new-branch block that
/// waits behind a lower one, doesn't replace it: both new-branch blocks are applied, and the
/// old one is dropped.
#[tokio::test]
async fn a_late_old_branch_block_never_replaces_a_waiting_new_one() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let x = run.host.branch(&a, 4, 3, 1).await;
    run.need_at(anchor + 6, &x[1..]).await;
    let y = run.host.branch(&a, 4, 4, 2).await;
    run.need_at(anchor + 5, &y[..3]).await;
    run.take_in(&y[2..3]).await;
    run.take_in(&x[1..]).await;
    run.take_in(&y[..1]).await;
    let processed = run.manager.wallet.read().await.processed_blocks();
    assert_eq!(processed.lock().await.len(), 1);
    run.take_in(&y[1..2]).await;
    let processed: Vec<_> = processed.lock().await.iter().map(|(hash, _)| *hash).collect();
    assert_eq!(processed, [core_hash(&y[0]), core_hash(&y[1]), core_hash(&y[2])]);
    assert!(run.manager.pipeline.is_complete());
    assert_eq!(run.manager.progress.last_processed(), anchor + 7);
}

impl Run {
    /// `n` tries to re-apply `h`'s block at `height` for the wallet, set off by applying
    /// `parent` each time; the stored copy is missing, and each copy fetched is applied but not
    /// stored. The requests for it they made, and the `ManagerError`s they gave.
    async fn reapply_tries(
        &mut self,
        parent: (&Header, u32),
        h: &Header,
        height: u32,
        n: u8,
    ) -> (usize, usize) {
        self.manager.wallet.write().await.set_reapply_heights(parent.1, BTreeSet::from([height]));
        self.mock.clear_sent().await;
        let mut errors = 0;
        for _ in 0..n {
            let round = (block(parent.0), parent.1);
            errors += manager_errors(
                &reapply_round(&mut self.manager, &self.mock, &mut self.inbound, round, &block(h))
                    .await,
            );
        }
        let asked = self.mock.sent_messages().await.into_iter().filter(|msg| {
            matches!(msg, NetworkMessage::GetData(inv) if inv == &[Inventory::Block(core_hash(h))])
        });
        (asked.count(), errors)
    }
}

/// T6: a rewind that drops a block clears its re-requests. The re-apply asks for x[1] three
/// times; a reorg away from x and back makes it wanted again, and it again gets three
/// re-requests before the fourth try leaves it.
#[tokio::test]
async fn attempts_reset_when_a_reorg_drops_the_block() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(4, 1).await;
    let advanced = moved(&mut run.sub, &a[3], None).await;
    run.handle(advanced).await;
    let x = run.host.branch(&a, 4, 2, 1).await;
    let parent = (&x[0], anchor + 5);
    assert_eq!(run.reapply_tries(parent, &x[1], anchor + 6, 3).await, (3, 0));

    let y = run.host.branch(&a, 4, 6, 2).await;
    let away = moved(&mut run.sub, &y[5], None).await;
    run.handle(away).await;
    let z = run.host.branch(&[&a[..], &x[..]].concat(), 6, 6, 3).await;
    let back = moved(&mut run.sub, &z[5], Some(anchor + 4)).await;
    run.handle(back).await;
    let again = run.reapply_tries(parent, &x[1], anchor + 6, 4).await;
    assert_eq!(again, (3, 1), "three re-requests again, then left");
}

#[tokio::test]
async fn a_returning_block_keeps_its_spent_storage_budget_by_hash() {
    let anchor = Host::anchor_height();
    let height = anchor + 6;
    let mut run = Run::new().await;
    let a = run.host.chain(6, 1).await;
    let advance = moved(&mut run.sub, &a[5], None).await;
    run.handle(advance).await;
    let parent = (&a[4], height - 1);
    assert_eq!(run.reapply_tries(parent, &a[5], height, 3).await, (3, 0));

    for (n, salt) in [(4, 2), (8, 4)] {
        let other = run.host.branch(&a, 4, n, salt).await;
        let away = moved(&mut run.sub, other.last().unwrap(), Some(anchor + 4)).await;
        run.handle(away).await;
        assert_ne!(core_hash(&other[1]), core_hash(&a[5]));
        assert_eq!(run.reapply_tries((&other[0], height - 1), &other[1], height, 3).await, (3, 0));

        let more = run.host.branch(&a, 6, n, salt + 1).await;
        let back = moved(&mut run.sub, more.last().unwrap(), Some(anchor + 4)).await;
        run.handle(back).await;
        if n == 4 {
            assert_eq!(run.reapply_tries(parent, &a[5], height, 4).await, (3, 1));
        }
    }

    let again = run.reapply_tries(parent, &a[5], height, 1).await;
    assert_eq!(again, (0, 1), "a rewind cannot grant a seventh storage request");
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    run.manager.tick(&network).await.unwrap();
    assert!(run.mock.sent_messages().await.is_empty(), "no retry deadline after six asks");
    assert!(run.manager.pipeline.is_complete());
}

#[tokio::test]
async fn a_retry_drops_a_stale_block_before_the_reorg_notice() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(6, 1).await;
    let advance = moved(&mut run.sub, &a[5], None).await;
    run.handle(advance).await;
    assert_eq!(run.reapply_tries((&a[4], anchor + 5), &a[5], anchor + 6, 4).await, (3, 1));
    run.mock.clear_sent().await;
    run.host.branch(&a, 4, 4, 2).await;
    assert!(run.manager.stalled.contains_key(&(anchor + 6, core_hash(&a[5]))));
    let state = run.manager.state();
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    run.manager.tick(&network).await.unwrap();
    assert!(run.mock.sent_messages().await.is_empty(), "no request for the old branch");
    assert!(run.manager.stalled.is_empty());
    assert_eq!(run.manager.state(), state);
}

#[tokio::test]
async fn progress_reports_the_lower_of_two_stalled_heights() {
    let anchor = Host::anchor_height();
    let mut run = Run::new().await;
    let a = run.host.chain(6, 1).await;
    let advance = moved(&mut run.sub, &a[5], None).await;
    run.handle(advance).await;
    let parent = (&a[0], anchor + 1);
    assert_eq!(run.reapply_tries(parent, &a[5], anchor + 6, 4).await, (3, 1));
    assert_eq!(run.reapply_tries(parent, &a[3], anchor + 4, 4).await, (3, 1));
    assert_eq!(run.manager.stalled.len(), 2);
    let SyncManagerProgress::Blocks(progress) = run.manager.progress() else {
        panic!("expected blocks progress");
    };
    assert_eq!(progress.stalled_height(), Some(anchor + 4));
}
