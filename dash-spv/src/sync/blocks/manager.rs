//! Blocks manager for parallel sync.
//!
//! Downloads blocks that matched wallet filters and processes them in height order.
//! Subscribes to BlockNeeded events and emits BlockProcessed events.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use tokio::sync::RwLock;
use tokio::time::{Duration, Instant};

use super::pipeline::BlocksPipeline;
use crate::client::chain::{ChainSub, SubItem};
use crate::error::SyncResult;
use crate::storage::{BlockHeaderStorage, BlockStorage};
use crate::sync::chain_input::{cut, frontier_at, locator_fork, Cut};
use crate::sync::{
    AppliedBlocks, BlocksProgress, ManagerIdentifier, SyncEvent, SyncManager, SyncState,
};
use crate::types::HashedBlock;
use key_wallet_manager::{BlockProcessingResult, FilterMatchKey, WalletId, WalletInterface};

/// T6 (rule 7) permits this many storage re-requests per round.
const MAX_BLOCK_ATTEMPTS: u8 = 3;
const MAX_RETRY_ROUNDS: u8 = 1;
const MAX_RUN_ATTEMPTS: u8 = (1 + MAX_RETRY_ROUNDS) * MAX_BLOCK_ATTEMPTS;
const RETRY_DELAY: Duration = Duration::from_secs(30);

type BlockKey = (u32, dashcore::BlockHash);

pub(super) struct StalledBlock {
    pub(super) retry_at: Option<Instant>,
    pub(super) wallets: BTreeSet<WalletId>,
    pub(super) scan: u64,
}

/// Blocks manager for downloading and processing matching blocks.
///
/// This manager:
/// - Subscribes to BlockNeeded events from FiltersManager
/// - Downloads blocks using pipelined requests
/// - Processes blocks through wallet in height order
/// - Emits BlockProcessed events
///
/// Generic over:
/// - `H: BlockHeaderStorage` for height lookups
/// - `B: BlockStorage` for storing and loading blocks
/// - `W: WalletInterface` for wallet operations
pub struct BlocksManager<H: BlockHeaderStorage, B: BlockStorage, W: WalletInterface> {
    /// Current progress of the manager.
    pub(super) progress: BlocksProgress,
    /// Block header storage (for height lookups).
    pub(super) header_storage: Arc<RwLock<H>>,
    /// Block storage (for storing and loading blocks).
    pub(super) block_storage: Arc<RwLock<B>>,
    /// Wallet for processing blocks.
    pub(super) wallet: Arc<RwLock<W>>,
    /// Pipeline for downloading blocks (handles buffering and height ordering).
    pub(super) pipeline: BlocksPipeline,
    /// Whether FiltersSyncComplete has been received.
    pub(super) filters_sync_complete: bool,
    /// Heights queued for a wallet re-apply, which must not move sync progress back.
    reapply_heights: BTreeSet<u32>,
    /// Storage re-requests in this round. Peer failures do not count.
    attempts: BTreeMap<BlockKey, u8>,
    /// Total storage re-requests, even if a fork later returns.
    spent: BTreeMap<BlockKey, u8>,
    pub(super) stalled: BTreeMap<BlockKey, StalledBlock>,
    /// The chain subscriber [`SyncManager::run`] takes; `None` in production until the chain
    /// is wired.
    pub(super) chain: Option<ChainSub>,
    /// Shared with the filters manager when both follow the chain.
    pub(crate) applied: Option<AppliedBlocks>,
    /// The highest block applied, in memory only: no block of another branch replaces it
    /// before a notice rewinds it.
    pub(super) frontier: Option<dashcore::BlockHash>,
}

impl<H: BlockHeaderStorage, B: BlockStorage, W: WalletInterface> BlocksManager<H, B, W> {
    /// Create a new blocks manager with the given storage references.
    pub async fn new(
        wallet: Arc<RwLock<W>>,
        header_storage: Arc<RwLock<H>>,
        block_storage: Arc<RwLock<B>>,
    ) -> Self {
        let last_processed_height = wallet.read().await.last_processed_height();

        let mut initial_progress = BlocksProgress::default();
        initial_progress.update_last_processed(last_processed_height);

        Self {
            progress: initial_progress,
            header_storage,
            block_storage,
            wallet,
            pipeline: BlocksPipeline::new(),
            filters_sync_complete: false,
            reapply_heights: BTreeSet::new(),
            attempts: BTreeMap::new(),
            spent: BTreeMap::new(),
            stalled: BTreeMap::new(),
            chain: None,
            applied: None,
            frontier: None,
        }
    }

    /// The manager following `sub` (PLAN-r1 §2.5); `None` leaves its chain input off.
    pub(crate) fn with_chain(mut self, sub: Option<(ChainSub, AppliedBlocks)>) -> Self {
        (self.chain, self.applied) = sub.unzip();
        self
    }

    /// PLAN-r0 §2.5's blocks row: a notice whose chain leaves the frontier or a block this
    /// manager holds, or a `Reorg`, rewinds it to the lowest such fork, as a `Resync` with no
    /// frontier does at its locator's fork. The blocks held off both the notice's chain and the
    /// stored one go. Filters still drive what it fetches.
    pub(super) async fn on_chain_item(&mut self, item: SubItem) -> SyncResult<Vec<SyncEvent>> {
        let Some((cut, pin)) = cut(&item, &mut self.frontier)? else {
            return Ok(vec![]);
        };
        let mut fork = match cut {
            Cut::Keep => None,
            Cut::At(fork) => Some(fork),
            Cut::Unplaced => {
                let locator = self.block_storage.read().await.locator().await?;
                match locator {
                    Some((hash, _)) => locator_fork(pin, &hash)?,
                    None => None,
                }
            }
        };
        let mut off = HashSet::new();
        for hash in self.pipeline.hashes() {
            if let Some(at) = locator_fork(pin, &hash)? {
                fork = Some(fork.map_or(at, |fork| fork.min(at)));
                if !self.on_stored_chain(&hash).await? {
                    off.insert(hash);
                }
            }
        }
        let Some(fork) = fork else {
            return Ok(vec![]);
        };
        self.pipeline.drop_blocks(&off);
        self.reapply_heights.retain(|&h| h <= fork);
        self.attempts.retain(|&(h, _), _| h <= fork);
        self.stalled.retain(|&(h, _), _| h <= fork);
        self.block_storage.write().await.truncate_above(fork).await?;
        if self.progress.last_processed() > fork {
            self.progress.update_last_processed(fork);
        }
        self.frontier = frontier_at(pin, self.progress.last_processed())?;
        Ok(vec![])
    }

    /// Whether `hash` is on the stored header chain; always for a manager with no chain input.
    async fn on_stored_chain(&self, hash: &dashcore::BlockHash) -> SyncResult<bool> {
        if self.applied.is_none() {
            return Ok(true);
        }
        Ok(self.header_storage.read().await.get_header_height_by_hash(hash).await?.is_some())
    }

    pub(super) fn send_pending(&mut self) -> SyncResult<()> {
        if self.progress.state() != SyncState::WaitingForConnections {
            self.pipeline.send_pending()?;
        }
        Ok(())
    }

    /// Process buffered blocks in height order.
    ///
    /// Uses the pipeline's height-ordering logic to ensure blocks are processed
    /// in the correct sequence.
    pub(super) async fn process_buffered_blocks(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        // Process blocks in height order using pipeline's ordering logic
        while let Some((block, height, interested, scan)) = self.pipeline.take_next_ordered_block()
        {
            let hash = *block.hash();

            // Process the block only for the wallets whose filter matched it.
            // Already-synced wallets that did not match are not touched.
            let reapply = self.reapply_heights.remove(&height);
            let Some(result) = self.apply_block(&block, height, &interested).await? else {
                continue;
            };
            self.progress.add_processed(1);
            if !reapply {
                self.attempts.remove(&(height, hash));
            }
            if !reapply && result.relevant_tx_count() > 0 {
                self.progress.add_relevant(1);
            }
            // Collect confirmed txids before moving new_scripts out of result
            let confirmed_txids: Vec<_> = result.relevant_txids().cloned().collect();
            if !reapply || height > self.progress.last_processed() {
                self.progress.update_last_processed(height);
                let left = match self.frontier {
                    Some(frontier) => !self.on_stored_chain(&frontier).await?,
                    None => false,
                };
                if !left {
                    self.frontier = Some(hash);
                }
            }

            events.push(SyncEvent::BlockProcessed {
                block_hash: hash,
                height,
                wallets: interested,
                new_scripts: result.new_scripts,
                confirmed_txids,
                scan,
            });

            events.extend(self.reapply_blocks(result.reapply_heights, scan).await?);
        }

        // Check if pipeline is empty
        if self.pipeline.is_complete() && self.state() == SyncState::Syncing {
            if self.filters_sync_complete {
                // Filters are done and pipeline is empty - we're fully synced
                self.progress.set_state(SyncState::Synced);
                tracing::info!(
                    "Block sync complete, processed {} blocks",
                    self.progress.processed()
                );
            } else {
                // Pipeline empty but filters still syncing - wait for more blocks
                self.progress.set_state(SyncState::WaitForEvents);
            }
        }

        Ok(events)
    }

    /// Applies `block` to `wallets`; `None` for a block off the stored header chain, checked
    /// under the wallets' lock, so no block a reorg left is applied after its wallet rewind.
    async fn apply_block(
        &mut self,
        block: &HashedBlock,
        height: u32,
        wallets: &BTreeSet<WalletId>,
    ) -> SyncResult<Option<BlockProcessingResult>> {
        let hash = *block.hash();
        // Both application and truncate take the records lock before the wallet lock.
        let applied = match &self.applied {
            Some(records) if !wallets.is_empty() => Some(records.lock().await),
            _ => None,
        };
        let wallet = Arc::clone(&self.wallet);
        let mut wallet = wallet.write().await;
        if !self.on_stored_chain(&hash).await? {
            tracing::debug!("Dropping block {hash} at height {height}: it left the chain");
            return Ok(None);
        }
        let result = wallet.process_block_for_wallets(block.block(), hash, height, wallets).await;
        if let Some(mut records) = applied.filter(|_| height > wallet.synced_height()) {
            let stored = wallet.wallets_behind(u32::MAX);
            let ids = wallets.iter().filter(|id| stored.contains(*id));
            records.extend(ids.map(|id| (height, hash, *id, wallet.wallet_removals(id))));
        }
        drop(wallet);

        let total_relevant = result.relevant_tx_count();
        let new_scripts_total: usize = result.new_scripts.values().map(|v| v.len()).sum();
        if total_relevant > 0 {
            tracing::info!(
                "Found {} relevant transactions ({} new, {} existing) {} at height {}, new scripts: {}",
                total_relevant,
                result.new_txids.len(),
                result.existing_txids.len(),
                hash,
                height,
                new_scripts_total
            );
        }
        if new_scripts_total > 0 {
            tracing::debug!(
                "Block {} generated {} new scripts for gap limit maintenance across {} wallets",
                height,
                new_scripts_total,
                result.new_scripts.len()
            );
        }

        // Only count new transactions to avoid double-counting during rescans
        self.progress.add_transactions(result.new_txids.len() as u32);
        Ok(Some(result))
    }

    /// Re-applies stored blocks to the wallets in `reapply`, returning a
    /// `BlockProcessed` per pass so the filters manager learns the scripts each
    /// pass derived, in the order the passes ran.
    async fn reapply_blocks(
        &mut self,
        reapply: BTreeMap<WalletId, BTreeSet<u32>>,
        mut scan: u64,
    ) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();
        let mut queue: BTreeSet<(u32, WalletId)> = reapply
            .into_iter()
            .flat_map(|(wallet_id, heights)| heights.into_iter().map(move |h| (h, wallet_id)))
            .collect();
        while let Some((height, wallet_id)) = queue.pop_first() {
            let stored = self.block_storage.read().await.load_block(height).await;
            let block = match stored {
                Ok(Some(block)) => block,
                Ok(None) => {
                    tracing::warn!("Cannot re-apply block at height {}: not in storage", height);
                    self.request_reapply(height, wallet_id, scan, &mut events).await;
                    continue;
                }
                Err(e) => {
                    tracing::warn!("Cannot re-apply block at height {}: {}", height, e);
                    self.request_reapply(height, wallet_id, scan, &mut events).await;
                    continue;
                }
            };
            let wallets = BTreeSet::from([wallet_id]);
            let Some(result) = self.apply_block(&block, height, &wallets).await? else {
                continue;
            };
            let key = (height, *block.hash());
            self.attempts.remove(&key);
            if let Some(mut stall) = self.stalled.remove(&key) {
                scan = scan.max(stall.scan);
                stall.wallets.remove(&wallet_id);
                queue.extend(stall.wallets.into_iter().map(|id| (height, id)));
            }
            let confirmed_txids = result.relevant_txids().cloned().collect();
            queue.extend(
                result.reapply_heights.into_iter().flat_map(|(wallet_id, heights)| {
                    heights.into_iter().map(move |h| (h, wallet_id))
                }),
            );
            events.push(SyncEvent::BlockProcessed {
                block_hash: *block.hash(),
                height,
                wallets,
                new_scripts: result.new_scripts,
                confirmed_txids,
                scan,
            });
        }
        Ok(events)
    }

    /// Queue a missing block for `wallet_id` or record the stall at the round limit.
    async fn request_reapply(
        &mut self,
        height: u32,
        wallet_id: WalletId,
        scan: u64,
        events: &mut Vec<SyncEvent>,
    ) {
        let header = self.header_storage.read().await.get_header(height).await;
        match header {
            Ok(Some(header)) => {
                let key = (height, *header.hash());
                if !self.pipeline.tracks(&key.1) && self.left(key, wallet_id, events) {
                    self.stalled.entry(key).and_modify(|stall| stall.scan = stall.scan.max(scan));
                    return;
                }
                self.queue_reapply(key, BTreeSet::from([wallet_id]), scan);
            }
            other => {
                tracing::warn!("Cannot request re-apply block at height {height}: header {other:?}")
            }
        }
    }

    fn queue_reapply(&mut self, key: BlockKey, wallets: BTreeSet<WalletId>, scan: u64) {
        if self.pipeline.queue([(FilterMatchKey::new(key.0, key.1), wallets)], scan) > 0 {
            *self.attempts.entry(key).or_default() += 1;
            *self.spent.entry(key).or_default() += 1;
            self.reapply_heights.insert(key.0);
            self.progress.add_requested(1);
        }
    }

    fn left(&mut self, key: BlockKey, wallet: WalletId, events: &mut Vec<SyncEvent>) -> bool {
        let spent = self.spent.get(&key).copied().unwrap_or(0);
        if spent < MAX_RUN_ATTEMPTS
            && self.attempts.get(&key).copied().unwrap_or(0) < MAX_BLOCK_ATTEMPTS
        {
            return false;
        }
        let stall = self.stalled.entry(key).or_insert_with(|| {
            let (height, hash) = key;
            let error = format!(
                "matched block {hash} at height {height} is still unusable after \
                 {spent} storage re-requests this run"
            );
            tracing::error!("{error}");
            events.push(SyncEvent::ManagerError {
                manager: ManagerIdentifier::Block,
                error,
            });
            StalledBlock {
                retry_at: (spent < MAX_RUN_ATTEMPTS).then(|| Instant::now() + RETRY_DELAY),
                wallets: BTreeSet::new(),
                scan: 0,
            }
        });
        if stall.retry_at.is_some() {
            stall.wallets.insert(wallet);
        }
        true
    }

    pub(super) async fn retry_stalled(&mut self) -> SyncResult<()> {
        if self.state() == SyncState::WaitingForConnections || self.stalled.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let due: Vec<_> = self
            .stalled
            .iter()
            .filter(|(_, stall)| stall.retry_at.is_some_and(|at| at <= now))
            .map(|(&key, _)| key)
            .collect();
        for key in due {
            let current = self.on_stored_chain(&key.1).await?;
            if let Some(stall) = self.stalled.remove(&key) {
                self.attempts.remove(&key);
                if current {
                    self.queue_reapply(key, stall.wallets, stall.scan);
                    self.progress.set_state(SyncState::Syncing);
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn was_left(&self, key: &BlockKey) -> bool {
        self.stalled.contains_key(key)
    }
}

impl<H: BlockHeaderStorage, B: BlockStorage, W: WalletInterface> std::fmt::Debug
    for BlocksManager<H, B, W>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlocksManager")
            .field("progress", &self.progress)
            .field("pipeline", &self.pipeline)
            .finish()
    }
}

#[cfg(test)]
pub(in crate::sync) mod tests {
    use super::*;
    use crate::client::ClientConfig;
    use crate::network::{
        Inbound, MessageType, Misbehaviour, NetworkManager, Priority, RequestKey, Subscription,
    };
    use crate::storage::store::Subscriber;
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentBlockStorage, StorageManager,
    };
    use crate::sync::blocks::pipeline::MAX_DECLARED_AHEAD;
    use crate::sync::{ManagerIdentifier, SyncEvent, SyncManagerProgress};
    use crate::test_utils::{get_block, test_socket_address, MockNetworkManager};
    use crate::types::HashedBlock;
    use crate::types::HashedBlockHeader;
    use dashcore::consensus::encode::{deserialize_partial, serialize};
    use dashcore::network::address::Address as PeerAddress;
    use dashcore::network::constants::{ServiceFlags, PROTOCOL_VERSION};
    use dashcore::network::message::{NetworkMessage, RawNetworkMessage};
    use dashcore::network::message_blockdata::Inventory;
    use dashcore::network::message_network::VersionMessage;
    use dashcore::Block;
    use key_wallet_manager::FilterMatchKey;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::tcp::OwnedWriteHalf;
    use tokio::net::TcpListener;

    use dashcore::{Address, BlockHash, Network};
    use key_wallet_manager::test_utils::{MockWallet, MOCK_WALLET_ID};
    use std::collections::{BTreeMap, BTreeSet};

    type TestBlocksManager =
        BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, MockWallet>;
    type TestSyncManager = dyn SyncManager;

    async fn create_test_manager() -> TestBlocksManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        BlocksManager::new(wallet, storage.block_headers(), storage.blocks()).await
    }

    #[tokio::test]
    async fn test_blocks_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::Block);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), [MessageType::Block]);
    }

    #[tokio::test]
    async fn test_blocks_manager_progress() {
        let mut manager = create_test_manager().await;
        manager.progress.update_last_processed(500);
        manager.progress.add_processed(10);

        let manager_ref: &TestSyncManager = &manager;
        let progress = manager_ref.progress();
        if let SyncManagerProgress::Blocks(blocks_progress) = progress {
            assert_eq!(blocks_progress.last_processed(), 500);
            assert_eq!(blocks_progress.processed(), 10);
        } else {
            panic!("Expected SyncManagerProgress::Blocks");
        }
    }

    fn blocks_needed(height: u32, hash: BlockHash) -> SyncEvent {
        SyncEvent::BlocksNeeded {
            blocks: BTreeMap::from([(
                FilterMatchKey::new(height, hash),
                BTreeSet::from([MOCK_WALLET_ID]),
            )]),
            scan: 0,
        }
    }

    #[tokio::test]
    async fn test_blocks_manager_handle_blocks_needed_event() {
        let mut manager = create_test_manager().await;
        manager.progress.set_state(SyncState::Synced);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();

        let block_hash = BlockHash::dummy(0);
        let events =
            manager.handle_sync_event(&blocks_needed(100, block_hash), &network).await.unwrap();

        // Should queue the block
        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(events.is_empty());
        assert_eq!(mock.sent_messages().await, vec![get_block(block_hash)]);

        // The first key is not released yet, as for a block that arrived but is not handled.
        let other_hash = BlockHash::dummy(1);
        manager.handle_sync_event(&blocks_needed(101, other_hash), &network).await.unwrap();
        assert_eq!(mock.sent_messages().await, vec![get_block(block_hash), get_block(other_hash)]);
    }

    #[tokio::test]
    async fn test_invalid_block_bans_its_peer_and_is_requested_again() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();

        let invalid = Block::dummy(100, vec![]);
        let hash = invalid.block_hash();
        manager.handle_sync_event(&blocks_needed(100, hash), &network).await.unwrap();
        assert_eq!(mock.sent_messages().await, vec![get_block(hash)]);

        let peer = test_socket_address(1);
        let reply = mock.capped_reply(&mut sub, NetworkMessage::Block(invalid)).await;
        let events = manager.handle_capped(reply, &network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(mock.banned_peers().await, vec![peer]);
        assert_eq!(mock.sent_messages().await, vec![get_block(hash), get_block(hash)]);
    }

    /// M17 (PLAN-r3 §2.5.5): an invalid tagged block reports its sender, answers the old
    /// request, and asks for the block again from a connection that has not sent it.
    #[tokio::test]
    async fn invalid_block_reports_and_reasks_an_untried_connection() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        let invalid = Block::dummy(100, vec![]);
        let key = RequestKey::Block(invalid.block_hash());
        manager
            .handle_sync_event(&blocks_needed(100, invalid.block_hash()), &network)
            .await
            .unwrap();
        let (old, sender) = (manager.pipeline.requests.id(&key), mock.live_peer(&key).unwrap());
        mock.inject(sender.addr(), NetworkMessage::Block(invalid)).await;
        let reply = loop {
            match sub.recv().await.unwrap() {
                Inbound::CreditAvailable => continue,
                item => break item,
            }
        };
        assert!(manager.handle_capped(reply, &network).await.unwrap().is_empty());
        assert_eq!(mock.misbehaved(), [(sender.addr(), Misbehaviour::InvalidBlock)]);
        assert_ne!(manager.pipeline.requests.id(&key), old);
        assert_eq!(mock.capped_requests_in_play(), 1, "the old request was not answered");
        let next = mock.live_peer(&key);
        assert!(next.is_some_and(|peer| peer != sender), "asked its sender again");
    }

    /// R1 n-2: an invalid block the pipeline never asked for is reported, and leaves no retry
    /// entry behind for a peer that is never closed to clear.
    #[tokio::test]
    async fn an_unsolicited_invalid_block_leaves_no_retry_entry() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        let invalid = Block::dummy(100, vec![]);
        let key = RequestKey::Block(invalid.block_hash());
        let local = test_socket_address(1);
        mock.inject(local, NetworkMessage::Block(invalid)).await;
        let reply = loop {
            match sub.recv().await.unwrap() {
                Inbound::CreditAvailable => continue,
                item => break item,
            }
        };
        assert!(manager.handle_capped(reply, &network).await.unwrap().is_empty());
        assert_eq!(mock.misbehaved(), [(local, Misbehaviour::InvalidBlock)]);
        assert!(!manager.pipeline.requests.has_retry(&key), "an unwanted block left a retry");
    }

    #[tokio::test]
    async fn stale_tagged_invalid_block_bans_its_sender() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        let invalid = Block::dummy(100, vec![]);
        let hash = invalid.block_hash();
        manager.handle_sync_event(&blocks_needed(100, hash), &network).await.unwrap();
        let reply = mock.capped_reply(&mut sub, NetworkMessage::Block(invalid)).await;
        assert!(matches!(
            reply,
            Inbound::Message {
                request: Some(_),
                ..
            }
        ));
        manager.stop_sync();
        assert!(manager.handle_capped(reply, &network).await.unwrap().is_empty());
        assert_eq!(mock.banned_peers().await, vec![test_socket_address(1)]);
    }

    #[tokio::test]
    async fn disconnect_returns_credit_and_stale_reply_keeps_replacement() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        let blocks = valid_blocks(1);
        store_headers(&manager, &blocks).await;
        manager.handle_sync_event(&needed(&blocks, 0..1), &network).await.unwrap();
        let msg = NetworkMessage::Block(blocks[0].clone());
        let stale = mock.capped_reply(&mut sub, msg.clone()).await;
        assert!(matches!(
            stale,
            Inbound::Message {
                request: Some(_),
                ..
            }
        ));
        mock.set_connected(0);
        manager.stop_sync();
        manager.handle_capped(Inbound::CreditAvailable, &network).await.unwrap();
        assert_eq!(mock.capped_requests_in_play(), 0, "disconnect returns the credit");
        mock.set_connected(1);
        manager.start_sync(&network).await.unwrap();
        let key = RequestKey::Block(blocks[0].block_hash());
        let replacement = manager.pipeline.requests.id(&key);
        assert!(replacement.is_some());
        manager.handle_capped(stale, &network).await.unwrap();
        assert_eq!(manager.pipeline.requests.id(&key), replacement, "old reply consumed new ID");
        assert_eq!(mock.capped_requests_in_play(), 1);
        let reply = mock.capped_reply(&mut sub, msg).await;
        manager.handle_capped(reply, &network).await.unwrap();
        assert_eq!(mock.capped_requests_in_play(), 0);
        assert_eq!(manager.progress.downloaded(), 1);
    }

    #[tokio::test]
    async fn stored_copy_returns_download_credit() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let blocks = valid_blocks(1);
        let wanted = needed(&blocks, 0..1);
        manager.handle_sync_event(&wanted, &network).await.unwrap();
        assert_eq!(mock.capped_requests_in_play(), 1);
        manager
            .block_storage
            .write()
            .await
            .store_block(0, HashedBlock::from(&blocks[0]))
            .await
            .unwrap();
        manager.handle_sync_event(&wanted, &network).await.unwrap();
        assert_eq!(mock.capped_requests_in_play(), 0, "storage supplied the pending block");
        assert!(manager.pipeline.is_complete());
    }

    #[tokio::test]
    async fn failed_request_reissued_after_backoff() {
        use futures::FutureExt;
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        let block = HashedBlock::dummy(200, vec![]);
        let hash = *block.hash();
        manager
            .header_storage
            .write()
            .await
            .store_headers_at_height(&[HashedBlockHeader::from(block.block().header)], 200)
            .await
            .unwrap();
        manager.request_reapply(200, MOCK_WALLET_ID, 0, &mut Vec::new()).await;
        manager.pipeline.send_pending().unwrap();
        let id = manager.pipeline.requests.id(&RequestKey::Block(hash)).unwrap();
        tokio::time::pause();
        for i in 0..3 {
            if i > 0 {
                sub.request(200, get_block(hash), Priority::Blocks).unwrap();
            }
            mock.fail_write(id);
        }
        let failure = sub.recv().now_or_never().flatten();
        assert!(matches!(&failure, Some(Inbound::RequestFailed(f, _)) if f.id == id));
        manager.handle_capped(failure.unwrap(), &network).await.unwrap();
        mock.clear_sent().await;
        tokio::time::advance(Duration::from_millis(999)).await;
        manager.tick(&network).await.unwrap();
        assert!(mock.sent_messages().await.is_empty(), "retry preceded its delay");
        tokio::time::advance(Duration::from_millis(1)).await;
        manager.tick(&network).await.unwrap();
        assert_eq!(requested_blocks(&mock).await, [hash], "one transport retry");
        tokio::time::resume();

        let mut events = Vec::new();
        for attempt in 1..=MAX_BLOCK_ATTEMPTS {
            assert_eq!(manager.attempts[&(200, hash)], attempt);
            let reply =
                mock.capped_reply(&mut sub, NetworkMessage::Block(block.block().clone())).await;
            assert!(matches!(reply, Inbound::Message { request: Some(ref tag), .. }
                if manager.pipeline.requests.received(tag, mock.as_ref())));
            assert!(manager.pipeline.receive_block(&block));
            manager.process_buffered_blocks().await.unwrap();
            manager.request_reapply(200, MOCK_WALLET_ID, 0, &mut events).await;
            manager.pipeline.send_pending().unwrap();
        }
        manager.request_reapply(200, MOCK_WALLET_ID, 0, &mut events).await;
        manager.pipeline.send_pending().unwrap();
        assert_eq!(manager_errors(&events), 1);
        assert_eq!(manager.progress.requested(), u32::from(MAX_BLOCK_ATTEMPTS));
        assert_eq!(requested_blocks(&mock).await.len(), usize::from(MAX_BLOCK_ATTEMPTS));
        assert!(manager.was_left(&(200, hash)));
        assert_eq!(mock.capped_requests_in_play(), 0);
    }

    /// `process_buffered_blocks` must call `process_block_for_wallets` with
    /// the exact wallet set carried in the pipeline so already-synced
    /// wallets are not touched by routing logic.
    #[tokio::test]
    async fn test_process_buffered_blocks_routes_wallet_set() {
        use dashcore::block::Header;
        use dashcore::{Block, TxMerkleNode};

        let mut manager = create_test_manager().await;
        manager.progress.set_state(SyncState::Syncing);

        let header = Header {
            version: dashcore::blockdata::block::Version::from_consensus(1),
            prev_blockhash: dashcore::BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: dashcore::CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let block = Block {
            header,
            txdata: vec![],
        };
        manager.pipeline.add_from_storage(
            HashedBlock::from(&block),
            100,
            BTreeSet::from([MOCK_WALLET_ID]),
            0,
        );

        let events = manager.process_buffered_blocks().await.unwrap();
        assert!(matches!(events.first(), Some(SyncEvent::BlockProcessed { .. })));

        // MOCK_WALLET_ID was in the routed set, so MockWallet recorded the
        // block. (MockWallet::process_block_for_wallets returns early when
        // its id is absent.)
        let processed = manager.wallet.read().await.processed_blocks();
        let processed = processed.lock().await;
        assert_eq!(processed.len(), 1);
        assert_eq!(processed[0].1, 100);
    }

    /// A re-application reports its own `BlockProcessed` with the scripts it
    /// derived, but does not count as another processed block.
    #[tokio::test]
    async fn test_process_buffered_blocks_reapplies_requested_stored_block() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        wallet.set_reapply_heights(100, BTreeSet::from([200]));
        let derived = Address::dummy(Network::Regtest, 7);
        wallet.set_derived_addresses(200, vec![derived.clone()]);
        let wallet = Arc::new(RwLock::new(wallet));
        let mut manager: TestBlocksManager =
            BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks()).await;
        manager.progress.set_state(SyncState::Syncing);

        manager
            .block_storage
            .write()
            .await
            .store_block(200, HashedBlock::dummy(200, vec![]))
            .await
            .unwrap();
        manager.pipeline.add_from_storage(
            HashedBlock::dummy(100, vec![]),
            100,
            BTreeSet::from([MOCK_WALLET_ID]),
            0,
        );

        let events = manager.process_buffered_blocks().await.unwrap();
        let reported: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                SyncEvent::BlockProcessed {
                    height,
                    wallets,
                    new_scripts,
                    ..
                } => Some((*height, wallets, new_scripts)),
                _ => None,
            })
            .collect();
        let wallets = BTreeSet::from([MOCK_WALLET_ID]);
        let derived_scripts = BTreeMap::from([(MOCK_WALLET_ID, vec![derived.script_pubkey()])]);
        assert_eq!(
            reported,
            vec![(100, &wallets, &BTreeMap::new()), (200, &wallets, &derived_scripts)]
        );

        let processed = wallet.read().await.processed_blocks();
        let heights: Vec<u32> = processed.lock().await.iter().map(|(_, h)| *h).collect();
        assert_eq!(heights, vec![100, 200]);
        assert_eq!(manager.progress.processed(), 1);
    }

    /// BL-1212: a `BlocksNeeded` of `scan` asking for `block` at `height` for `wallet`.
    fn asked_by_scan(height: u32, block: &HashedBlock, wallet: WalletId, scan: u64) -> SyncEvent {
        SyncEvent::BlocksNeeded {
            blocks: BTreeMap::from([(
                FilterMatchKey::new(height, *block.hash()),
                BTreeSet::from([wallet]),
            )]),
            scan,
        }
    }

    /// BL-1212: the height, wallets and scan of each `BlockProcessed` among `events`.
    fn reported_scans(events: &[SyncEvent]) -> Vec<(u32, BTreeSet<WalletId>, u64)> {
        events
            .iter()
            .filter_map(|event| match event {
                SyncEvent::BlockProcessed {
                    height,
                    wallets,
                    scan,
                    ..
                } => Some((*height, wallets.clone(), *scan)),
                _ => None,
            })
            .collect()
    }

    /// BL-1212: block 50 is stalled from scan 0 for wallet W, and W's ask of scan 1 joins the
    /// stall. Block 30 is applied for the mock wallet at scan 0 and re-applies the stored block
    /// 50, which settles the stall and applies block 50 for W as well. Both applications of block
    /// 50 carry scan 1.
    #[tokio::test]
    async fn a_stall_settled_by_an_older_re_application_carries_the_newest_ask() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        wallet.set_reapply_heights(30, BTreeSet::from([50]));
        let mut manager: TestBlocksManager = BlocksManager::new(
            Arc::new(RwLock::new(wallet)),
            storage.block_headers(),
            storage.blocks(),
        )
        .await;
        manager.progress.set_state(SyncState::Syncing);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let block = HashedBlock::dummy(50, vec![]);
        manager.block_storage.write().await.store_block(50, block.clone()).await.unwrap();
        let other: WalletId = [0xEE; 32];
        let key = (50, *block.hash());
        manager.stalled.insert(
            key,
            StalledBlock {
                retry_at: Some(Instant::now() + RETRY_DELAY),
                wallets: BTreeSet::from([other]),
                scan: 0,
            },
        );

        let ask = asked_by_scan(50, &block, other, 1);
        assert!(
            reported_scans(&manager.handle_sync_event(&ask, &network).await.unwrap()).is_empty()
        );
        let parent = HashedBlock::dummy(30, vec![]);
        manager.pipeline.add_from_storage(parent, 30, BTreeSet::from([MOCK_WALLET_ID]), 0);
        let events = manager.process_buffered_blocks().await.unwrap();

        let mock_wallet = BTreeSet::from([MOCK_WALLET_ID]);
        assert_eq!(
            reported_scans(&events),
            vec![
                (30, mock_wallet.clone(), 0),
                (50, mock_wallet, 1),
                (50, BTreeSet::from([other]), 1)
            ]
        );
        assert!(!manager.stalled.contains_key(&key), "the re-application settles the stall");
    }

    /// BL-1212: block 50 is stalled from scan 1 and its stored copy is missing. Block 30 is
    /// applied at scan 2 and re-applies block 50, which finds the stall again and raises its scan.
    /// The retry fetches block 50, and its application carries scan 2.
    #[tokio::test]
    async fn a_stall_found_by_a_newer_re_application_retries_with_its_scan() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        wallet.set_reapply_heights(30, BTreeSet::from([50]));
        let mut manager: TestBlocksManager = BlocksManager::new(
            Arc::new(RwLock::new(wallet)),
            storage.block_headers(),
            storage.blocks(),
        )
        .await;
        manager.progress.set_state(SyncState::Syncing);
        let block = HashedBlock::dummy(50, vec![]);
        let header = HashedBlockHeader::from(block.block().header);
        let headers = manager.header_storage.clone();
        headers.write().await.store_headers_at_height(&[header], 50).await.unwrap();
        let key = (50, *block.hash());
        manager.attempts.insert(key, MAX_BLOCK_ATTEMPTS);
        manager.stalled.insert(
            key,
            StalledBlock {
                retry_at: Some(Instant::now()),
                wallets: BTreeSet::new(),
                scan: 1,
            },
        );

        let parent = HashedBlock::dummy(30, vec![]);
        manager.pipeline.add_from_storage(parent, 30, BTreeSet::from([MOCK_WALLET_ID]), 2);
        let events = manager.process_buffered_blocks().await.unwrap();
        let mock_wallet = BTreeSet::from([MOCK_WALLET_ID]);
        assert_eq!(reported_scans(&events), vec![(30, mock_wallet.clone(), 2)]);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        manager.retry_stalled().await.unwrap();
        manager.pipeline.send_pending().unwrap();
        assert_eq!(mock.sent_messages().await, vec![get_block(*block.hash())]);
        assert!(manager.pipeline.receive_block(&block));
        let events = manager.process_buffered_blocks().await.unwrap();
        assert_eq!(reported_scans(&events), vec![(50, mock_wallet, 2)]);
    }

    async fn reapply_download_witness(corrupt: bool, from: u32, to: u32) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        wallet.set_reapply_heights(from, BTreeSet::from([to]));
        let wallet = Arc::new(RwLock::new(wallet));
        let mut manager: TestBlocksManager =
            BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks()).await;
        manager.progress.set_state(SyncState::Syncing);
        let block = HashedBlock::dummy(to, vec![]);
        manager
            .header_storage
            .write()
            .await
            .store_headers_at_height(&[HashedBlockHeader::from(block.block().header)], to)
            .await
            .unwrap();
        if corrupt {
            manager.block_storage.write().await.store_block(to, block.clone()).await.unwrap();
            let mut changed = block.block().clone();
            changed.txdata[0].output[0].value ^= 1;
            let mut bytes = serialize(block.hash());
            bytes.extend(serialize(&changed));
            storage
                .store()
                .run(move |s| s.put_sub(Subscriber::Blocks, to, &[&bytes]))
                .await
                .unwrap();
        }
        manager.pipeline.add_from_storage(
            HashedBlock::dummy(from, vec![]),
            from,
            BTreeSet::from([MOCK_WALLET_ID]),
            0,
        );
        let events = manager.process_buffered_blocks().await.unwrap();
        assert!(!events.iter().any(
            |event| matches!(event, SyncEvent::BlockProcessed { height, .. } if *height == to)
        ));
        assert!(manager.pipeline.has_pending_requests());
        assert_eq!(manager.progress.requested(), 1);
        let processed = wallet.read().await.processed_blocks();
        assert_eq!(processed.lock().await.iter().map(|(_, h)| *h).collect::<Vec<_>>(), vec![from]);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        manager.pipeline.send_pending().unwrap();
        assert_eq!(mock.sent_messages().await, vec![get_block(*block.hash())]);
        assert!(manager.pipeline.receive_block(&block));
        let events = manager.process_buffered_blocks().await.unwrap();
        assert!(events.iter().any(|event| matches!(event,
            SyncEvent::BlockProcessed {height, wallets, ..} if *height == to && wallets == &BTreeSet::from([MOCK_WALLET_ID]))));
        assert_eq!(manager.progress.processed(), 2);
        assert_eq!(manager.progress.last_processed(), from.max(to));
    }

    #[tokio::test]
    async fn a_refused_stored_block_is_requested_again() {
        reapply_download_witness(true, 100, 200).await;
    }

    #[tokio::test]
    async fn a_missing_stored_block_is_requested_again() {
        reapply_download_witness(false, 100, 200).await;
    }

    #[tokio::test]
    async fn a_redownloaded_reapply_block_does_not_move_progress_back() {
        reapply_download_witness(false, 300, 200).await;
    }

    #[tokio::test]
    async fn only_a_reapply_keeps_last_processed_from_moving_back() {
        let mut manager = create_test_manager().await;
        manager.progress.set_state(SyncState::Syncing);
        manager.progress.update_last_processed(300);
        manager.reapply_heights.insert(200);
        for (height, last_processed) in [(200, 300), (400, 400), (250, 250)] {
            manager.pipeline.add_from_storage(
                HashedBlock::dummy(height, vec![]),
                height,
                BTreeSet::from([MOCK_WALLET_ID]),
                0,
            );
            manager.process_buffered_blocks().await.unwrap();
            assert_eq!(manager.progress.last_processed(), last_processed, "after {height}");
        }
    }

    #[tokio::test]
    async fn a_reapply_counts_only_the_blocks_it_queues() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let blocks: Vec<_> = (200..203).map(|h| HashedBlock::dummy(h, vec![])).collect();
        let headers: Vec<_> =
            blocks.iter().map(|b| HashedBlockHeader::from(b.block().header)).collect();
        manager.header_storage.write().await.store_headers_at_height(&headers, 200).await.unwrap();

        manager.handle_sync_event(&blocks_needed(200, *blocks[0].hash()), &network).await.unwrap();
        let requested = manager.progress.requested();
        manager.request_reapply(200, MOCK_WALLET_ID, 0, &mut Vec::new()).await;
        assert!(manager.reapply_heights.is_empty());
        assert_eq!(manager.progress.requested(), requested);

        manager.request_reapply(201, MOCK_WALLET_ID, 0, &mut Vec::new()).await;
        manager.request_reapply(202, MOCK_WALLET_ID, 0, &mut Vec::new()).await;
        assert_eq!(manager.reapply_heights, BTreeSet::from([201, 202]));
        assert_eq!(manager.progress.requested(), requested + 2);

        manager.pipeline.send_pending().unwrap();
        for block in &blocks {
            assert!(manager.pipeline.receive_block(block));
        }
        manager.process_buffered_blocks().await.unwrap();
        assert_eq!(manager.progress.processed(), manager.progress.requested());
        assert!(manager.reapply_heights.is_empty());
    }

    /// A wallet that is NOT in the pipeline's interested set must not be
    /// routed the block. Two wallets are registered, but only `wallet_in`
    /// appears in the routed set; the other wallet's processed log must
    /// stay empty for that block.
    #[tokio::test]
    async fn test_process_buffered_blocks_excludes_uninterested_wallet() {
        use dashcore::block::Header;
        use dashcore::{Block, TxMerkleNode};
        use key_wallet_manager::test_utils::{MockWalletState, MultiMockWallet};
        use key_wallet_manager::WalletId;

        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let multi = MultiMockWallet::new();
        let wallet_in: WalletId = [0xAA; 32];
        let wallet_out: WalletId = [0xBB; 32];
        let multi = Arc::new(RwLock::new(multi));
        {
            let mut w = multi.write().await;
            w.insert_wallet(wallet_in, MockWalletState::default());
            w.insert_wallet(wallet_out, MockWalletState::default());
        }
        let mut manager: BlocksManager<
            PersistentBlockHeaderStorage,
            PersistentBlockStorage,
            MultiMockWallet,
        > = BlocksManager::new(multi.clone(), storage.block_headers(), storage.blocks()).await;
        manager.progress.set_state(SyncState::Syncing);

        let header = Header {
            version: dashcore::blockdata::block::Version::from_consensus(1),
            prev_blockhash: dashcore::BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: dashcore::CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let block = Block {
            header,
            txdata: vec![],
        };
        // Only wallet_in is in the routed set.
        manager.pipeline.add_from_storage(
            HashedBlock::from(&block),
            100,
            BTreeSet::from([wallet_in]),
            0,
        );

        let _ = manager.process_buffered_blocks().await.unwrap();

        let processed = multi.read().await.processed();
        let processed = processed.lock().await;
        // Exactly one entry, for wallet_in only.
        assert_eq!(processed.len(), 1);
        assert_eq!(processed[0].0, wallet_in);
        assert_eq!(processed[0].2, 100);
        assert!(
            !processed.iter().any(|(id, _, _)| *id == wallet_out),
            "wallet_out was not in the routed set, must not be processed"
        );
    }

    /// `on_disconnect` for `BlocksManager` keeps the downloaded buffer, the
    /// per-block wallet routing, and the `filters_sync_complete` flag; the
    /// broker keeps the in-flight requests and sends them to the peers that
    /// are left. Without this preservation, blocks waiting
    /// in `downloaded` for height ordering would be dropped, leaving
    /// `FiltersManager.tracker` entries that never get decremented.
    #[tokio::test]
    async fn test_on_disconnect_preserves_pipeline_work() {
        use dashcore::block::Header;
        use dashcore::{Block, TxMerkleNode};

        let mut manager = create_test_manager().await;
        manager.filters_sync_complete = true;

        let header = Header {
            version: dashcore::blockdata::block::Version::from_consensus(1),
            prev_blockhash: dashcore::BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: dashcore::CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let block = Block {
            header,
            txdata: vec![],
        };

        // Already-downloaded block sitting in the pipeline.
        manager.pipeline.add_from_storage(
            HashedBlock::from(&block),
            200,
            BTreeSet::from([MOCK_WALLET_ID]),
            0,
        );

        manager.on_disconnect();

        assert!(!manager.pipeline.is_complete(), "downloaded buffer must survive on_disconnect");
        assert!(manager.filters_sync_complete);
    }

    fn blocks_needed_for(blocks: &[(u32, dashcore::BlockHash)]) -> SyncEvent {
        SyncEvent::BlocksNeeded {
            blocks: blocks
                .iter()
                .map(|(height, hash)| {
                    (FilterMatchKey::new(*height, *hash), BTreeSet::from([MOCK_WALLET_ID]))
                })
                .collect(),
            scan: 0,
        }
    }

    /// The blocks asked for since the mock's recorders were last cleared, sorted.
    async fn requested_blocks(mock: &MockNetworkManager) -> Vec<dashcore::BlockHash> {
        let mut hashes: Vec<_> = mock
            .sent_messages()
            .await
            .into_iter()
            .flat_map(|msg| match msg {
                NetworkMessage::GetData(inv) => inv,
                _ => vec![],
            })
            .filter_map(|inv| match inv {
                Inventory::Block(hash) => Some(hash),
                _ => None,
            })
            .collect();
        hashes.sort();
        hashes
    }

    /// The broker settles a block when it arrives, while the block still waits in this
    /// manager's inbound channel. The next `BlocksNeeded`, which the filters manager
    /// sends again for blocks still in flight, must not ask for it again: on a dense
    /// scan those repeats kept the download from making progress.
    #[tokio::test]
    async fn test_an_arrived_block_is_not_requested_again_by_the_next_blocks_needed() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let [a, b, c] = [1, 2, 3].map(|id| dashcore::block::Header::dummy(id).block_hash());

        manager
            .handle_sync_event(&blocks_needed_for(&[(100, a), (101, b)]), &network)
            .await
            .unwrap();
        let mut first = vec![a, b];
        first.sort();
        assert_eq!(requested_blocks(&mock).await, first);

        // Both blocks arrive and the broker settles them; this manager hasn't handled them.
        mock.clear_sent().await;

        manager
            .handle_sync_event(&blocks_needed_for(&[(100, a), (102, c)]), &network)
            .await
            .unwrap();
        assert_eq!(requested_blocks(&mock).await, vec![c], "only the new block is requested");
    }

    /// The broker settles a block when a copy arrives, so a copy that fails validation
    /// must be asked for again; an invalid block nobody wants is not.
    #[tokio::test]
    async fn test_a_block_that_fails_validation_is_requested_again() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        // No transactions, so neither merkle root matches.
        let [wanted, unwanted] = [1, 2].map(|id| Block {
            header: dashcore::block::Header::dummy(id),
            txdata: vec![],
        });
        manager
            .handle_sync_event(&blocks_needed_for(&[(100, wanted.block_hash())]), &network)
            .await
            .unwrap();

        mock.clear_sent().await;
        for block in [&wanted, &unwanted] {
            let reply = mock.capped_reply(&mut sub, NetworkMessage::Block(block.clone())).await;
            assert!(manager.handle_capped(reply, &network).await.unwrap().is_empty());
        }
        assert_eq!(requested_blocks(&mock).await, vec![wanted.block_hash()]);
    }

    /// Blocks are declared at most [`MAX_DECLARED_AHEAD`] ahead of what this manager has
    /// taken in, lowest height first, as before #902. Each block taken in frees a place,
    /// so the download still finishes.
    #[tokio::test]
    async fn test_blocks_are_declared_at_most_a_window_ahead() {
        const COUNT: usize = 3 * MAX_DECLARED_AHEAD + 5;
        let blocks = valid_blocks(COUNT);
        let mut manager = create_test_manager().await;
        store_headers(&manager, &blocks).await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();

        let needed: Vec<(u32, dashcore::BlockHash)> =
            blocks.iter().enumerate().map(|(height, b)| (height as u32, b.block_hash())).collect();
        manager.handle_sync_event(&blocks_needed_for(&needed), &network).await.unwrap();
        assert_eq!(mock.sent_messages().await.len(), MAX_DECLARED_AHEAD, "the window fills");

        for (taken_in, block) in blocks.iter().enumerate() {
            let requested = requested_blocks(&mock).await;
            assert!(
                requested.len() - taken_in <= MAX_DECLARED_AHEAD,
                "{} declared ahead of {taken_in} taken in",
                requested.len() - taken_in
            );
            assert!(requested.contains(&block.block_hash()), "the next height is declared");
            let msg = NetworkMessage::Block(block.clone()).into();
            manager
                .handle_message(
                    crate::network::PeerRef::mock(test_socket_address(1), 1),
                    msg,
                    &network,
                )
                .await
                .unwrap();
        }

        assert_eq!(requested_blocks(&mock).await.len(), COUNT, "each block declared once");
        assert!(manager.pipeline.is_complete());
        assert_eq!(manager.progress.downloaded(), COUNT as u32);
    }

    /// `count` blocks at heights `0..count` that pass validation.
    fn valid_blocks(count: usize) -> Vec<Block> {
        let address = dashcore::Address::dummy(dashcore::Network::Regtest, 0);
        dashcore::block::Header::dummy_batch(0..count as u32)
            .into_iter()
            .enumerate()
            .map(|(i, header)| {
                let coinbase = dashcore::Transaction::dummy_coinbase(&address, 50 + i as u64);
                let mut block = Block {
                    header,
                    txdata: vec![coinbase],
                };
                block.header.merkle_root = block.compute_merkle_root().unwrap();
                block
            })
            .collect()
    }

    async fn store_headers(manager: &TestBlocksManager, blocks: &[Block]) {
        let headers: Vec<_> = blocks.iter().map(|b| HashedBlockHeader::from(&b.header)).collect();
        manager.header_storage.write().await.store_headers(&headers).await.unwrap();
    }

    fn needed(blocks: &[Block], heights: std::ops::Range<usize>) -> SyncEvent {
        let keys: Vec<_> = heights.map(|h| (h as u32, blocks[h].block_hash())).collect();
        blocks_needed_for(&keys)
    }

    /// A block taken in whose handling then fails frees a place with no declaration
    /// after it; the tick declares the next block, or the download would stop there.
    #[tokio::test]
    async fn test_tick_refills_a_place_freed_by_a_failed_block() {
        let blocks = valid_blocks(MAX_DECLARED_AHEAD + 1);
        // No headers stored: handling fails at the height lookup, after the block is taken in.
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        manager.handle_sync_event(&needed(&blocks, 0..blocks.len()), &network).await.unwrap();
        assert_eq!(requested_blocks(&mock).await.len(), MAX_DECLARED_AHEAD);

        let msg = NetworkMessage::Block(blocks[0].clone()).into();
        assert!(manager
            .handle_message(crate::network::PeerRef::mock(test_socket_address(1), 1), msg, &network)
            .await
            .is_err());
        assert_eq!(requested_blocks(&mock).await.len(), MAX_DECLARED_AHEAD);

        manager.tick(&network).await.unwrap();
        let last = blocks[MAX_DECLARED_AHEAD].block_hash();
        assert!(requested_blocks(&mock).await.contains(&last), "the tick declares the next");
    }

    /// Lower heights queued after the window filled (a rescan) go before higher ones
    /// queued earlier: blocks are processed in height order, so the lowest is the one
    /// processing waits for.
    #[tokio::test]
    async fn test_lower_heights_queued_later_are_declared_first() {
        let blocks = valid_blocks(2 * MAX_DECLARED_AHEAD + 1);
        let mut manager = create_test_manager().await;
        store_headers(&manager, &blocks).await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();

        // Heights 20..=40: the window takes 20..40, height 40 waits.
        let high = MAX_DECLARED_AHEAD..blocks.len();
        manager.handle_sync_event(&needed(&blocks, high), &network).await.unwrap();
        manager.handle_sync_event(&needed(&blocks, 0..5), &network).await.unwrap();
        mock.clear_sent().await;

        let msg = NetworkMessage::Block(blocks[MAX_DECLARED_AHEAD].clone()).into();
        manager
            .handle_message(crate::network::PeerRef::mock(test_socket_address(1), 1), msg, &network)
            .await
            .unwrap();
        assert_eq!(requested_blocks(&mock).await, vec![blocks[0].block_hash()]);
    }

    fn peer_version(client: SocketAddr) -> VersionMessage {
        let services = ServiceFlags::NETWORK | ServiceFlags::BLOOM;
        VersionMessage {
            version: PROTOCOL_VERSION,
            services,
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
            receiver: PeerAddress::new(&client, ServiceFlags::NETWORK),
            sender: PeerAddress::new(&"127.0.0.1:0".parse().unwrap(), services),
            nonce: 1,
            user_agent: "/blocks-test:0.1/".to_owned(),
            start_height: 2,
            relay: false,
            mn_auth_challenge: [0; 32],
            masternode_connection: false,
        }
    }

    async fn send_message(writer: &mut OwnedWriteHalf, payload: NetworkMessage) {
        let raw = RawNetworkMessage {
            magic: dashcore::Network::Regtest.magic(),
            payload,
        };
        let _ = writer.write_all(&serialize(&raw)).await;
    }

    /// Serves `block` from a fake peer at `listener`. The first `getdata` for it, across
    /// every peer sharing `asked`, closes its connection unanswered, as if the peer were
    /// lost with the request in flight; later ones are answered.
    async fn serve_block(listener: TcpListener, block: Block, asked: Arc<AtomicUsize>) {
        while let Ok((stream, client)) = listener.accept().await {
            let (block, asked) = (block.clone(), asked.clone());
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                send_message(&mut writer, NetworkMessage::Version(peer_version(client))).await;
                send_message(&mut writer, NetworkMessage::Verack).await;
                let (mut pending, mut chunk) = (Vec::new(), [0u8; 4096]);
                loop {
                    match reader.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                    while let Ok((raw, used)) = deserialize_partial::<RawNetworkMessage>(&pending) {
                        pending.drain(..used);
                        match raw.payload {
                            // Unanswered, the supervisor keeps the peer as a backup.
                            NetworkMessage::Ping(nonce) => {
                                send_message(&mut writer, NetworkMessage::Pong(nonce)).await
                            }
                            NetworkMessage::GetData(inv)
                                if inv.contains(&Inventory::Block(block.block_hash())) =>
                            {
                                if asked.fetch_add(1, Ordering::SeqCst) == 0 {
                                    return;
                                }
                                send_message(&mut writer, NetworkMessage::Block(block.clone()))
                                    .await;
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    }

    /// The other side of declaring each block once: a block whose peer is lost before it
    /// arrives is still fetched with no second declaration. The broker keeps the request
    /// and sends it to the other peer, on the disconnect or, if that is slow to show, as
    /// an endgame hedge.
    #[tokio::test]
    async fn test_a_block_whose_peer_disconnects_is_still_fetched() {
        let address = dashcore::Address::dummy(dashcore::Network::Regtest, 0);
        let mut headers = dashcore::block::Header::dummy_batch(0..3);
        let mut block = Block {
            header: headers[2],
            txdata: vec![dashcore::Transaction::dummy_coinbase(&address, 50)],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        headers[2] = block.header;

        let mut manager = create_test_manager().await;
        manager
            .header_storage
            .write()
            .await
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();

        let asked = Arc::new(AtomicUsize::new(0));
        let mut peers = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            peers.push(listener.local_addr().unwrap());
            tokio::spawn(serve_block(listener, block.clone(), asked.clone()));
        }
        let storage = tempfile::TempDir::new().unwrap();
        let mut config = ClientConfig::regtest()
            .with_restrict_to_configured_peers(true)
            .with_storage_path(storage.path());
        config.peers = peers;
        config.max_peers = 2;
        config.enable_filters = false;
        config.enable_masternodes = false;
        config.transport_preference = crate::network::TransportPreference::V1Only;
        let network: Arc<dyn NetworkManager> =
            Arc::new(crate::network::router::tests::on_sockets(&config));
        let mut inbound = manager.subscription(&network).await.unwrap();
        network.start().await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while network.connected_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both peers must connect");

        manager
            .handle_sync_event(&blocks_needed_for(&[(2, block.block_hash())]), &network)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while !manager.pipeline.is_complete() {
                let item = inbound.recv().await.unwrap();
                manager.handle_capped(item, &network).await.unwrap();
            }
        })
        .await
        .expect("the block must still arrive after its first peer closed");

        assert!(
            asked.load(Ordering::SeqCst) >= 2,
            "the first getdata went unanswered, so the block came from a later one"
        );
        assert!(manager.pipeline.is_complete());
        assert_eq!(manager.progress.downloaded(), 1);
        network.stop().await;
    }

    /// The log lines at WARN and above on this thread while it lives.
    struct Logged {
        lines: std::sync::mpsc::Receiver<Vec<u8>>,
        text: String,
        _guard: tracing::subscriber::DefaultGuard,
        /// A second live dispatcher, so a callsite another thread registers first is not
        /// disabled for this one.
        _second: tracing::Dispatch,
    }

    struct LineWriter(std::sync::mpsc::Sender<Vec<u8>>);

    impl std::io::Write for LineWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logged {
        fn capture() -> Self {
            let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
            let (sender, lines) = std::sync::mpsc::channel();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || LineWriter(sender.clone()))
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            Self {
                lines,
                text: String::new(),
                _guard: guard,
                _second: second,
            }
        }

        /// The lines naming both `height` and `hash`.
        fn naming(&mut self, height: u32, hash: BlockHash) -> usize {
            while let Ok(chunk) = self.lines.try_recv() {
                self.text.push_str(&String::from_utf8_lossy(&chunk));
            }
            let (height, hash) = (format!("height {height}"), hash.to_string());
            self.text.lines().filter(|l| l.contains(&height) && l.contains(&hash)).count()
        }
    }

    /// The `ManagerError`s among `events`.
    pub(in crate::sync) fn manager_errors(events: &[SyncEvent]) -> usize {
        events.iter().filter(|e| matches!(e, SyncEvent::ManagerError { .. })).count()
    }

    impl<H: BlockHeaderStorage, B: BlockStorage, W: WalletInterface> BlocksManager<H, B, W> {
        pub(in crate::sync) async fn reapply_for_wallet(
            &mut self,
            height: u32,
            wallet: WalletId,
        ) -> Vec<SyncEvent> {
            self.reapply_blocks(BTreeMap::from([(wallet, BTreeSet::from([height]))]), u64::MAX)
                .await
                .unwrap()
        }

        /// BL-1212: block `hash` at `height` stalled from `scan` for no wallet yet, its retry
        /// not due.
        pub(in crate::sync) fn stall_from(&mut self, height: u32, hash: BlockHash, scan: u64) {
            let stall = StalledBlock {
                retry_at: Some(Instant::now() + RETRY_DELAY),
                wallets: BTreeSet::new(),
                scan,
            };
            self.stalled.insert((height, hash), stall);
        }
    }

    /// One re-apply try: `parent` is applied for the wallet and sets off a re-apply of `wanted`
    /// from storage; a copy of `wanted` that is asked for arrives and is applied, not stored.
    pub(in crate::sync) async fn reapply_round<H, B, W>(
        manager: &mut BlocksManager<H, B, W>,
        mock: &MockNetworkManager,
        sub: &mut Subscription,
        (parent, height): (HashedBlock, u32),
        wanted: &HashedBlock,
    ) -> Vec<SyncEvent>
    where
        H: BlockHeaderStorage,
        B: BlockStorage,
        W: WalletInterface,
    {
        manager.pipeline.add_from_storage(parent, height, BTreeSet::from([MOCK_WALLET_ID]), 0);
        let mut events = manager.process_buffered_blocks().await.unwrap();
        manager.pipeline.send_pending().unwrap();
        if manager.pipeline.requests.id(&RequestKey::Block(*wanted.hash())).is_some() {
            let reply = mock.capped_reply(sub, NetworkMessage::Block(wanted.block().clone())).await;
            assert!(matches!(reply, Inbound::Message { request: Some(ref tag), .. }
                if manager.pipeline.requests.received(tag, mock)));
            assert!(manager.pipeline.receive_block(wanted));
            events.extend(manager.process_buffered_blocks().await.unwrap());
        }
        events
    }

    /// Both missing and corrupt blocks get three storage re-requests per round. The next
    /// miss reports the stall once. No call returns an error for the coordinator to report,
    /// and no further request goes out before the retry deadline.
    mod unusable_matched_block_gives_up_after_three_tries {
        use super::*;

        /// The reapply arms: applying block 100 re-applies block 200, whose stored copy is
        /// missing or refused. Each copy fetched is applied but not stored, so the stored one
        /// stays unusable, and block 100 is applied again, five times.
        async fn reapply(corrupt: bool) {
            let mut logged = Logged::capture();
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            let mut wallet = MockWallet::new();
            wallet.set_reapply_heights(100, BTreeSet::from([200]));
            let mut manager: TestBlocksManager = BlocksManager::new(
                Arc::new(RwLock::new(wallet)),
                storage.block_headers(),
                storage.blocks(),
            )
            .await;
            manager.progress.set_state(SyncState::Syncing);
            let block = HashedBlock::dummy(200, vec![]);
            let header = HashedBlockHeader::from(block.block().header);
            let headers = manager.header_storage.clone();
            headers.write().await.store_headers_at_height(&[header], 200).await.unwrap();
            if corrupt {
                manager.block_storage.write().await.store_block(200, block.clone()).await.unwrap();
                let mut changed = block.block().clone();
                changed.txdata[0].output[0].value ^= 1;
                let mut bytes = serialize(block.hash());
                bytes.extend(serialize(&changed));
                let put =
                    storage.store().run(move |s| s.put_sub(Subscriber::Blocks, 200, &[&bytes]));
                put.await.unwrap();
            }
            let mock = Arc::new(MockNetworkManager::new());
            let network: Arc<dyn NetworkManager> = mock.clone();
            let mut sub = manager.subscription(&network).await.unwrap();
            let mut errors = 0;
            for _ in 0..5 {
                let parent = (HashedBlock::dummy(100, vec![]), 100);
                errors += manager_errors(
                    &reapply_round(&mut manager, &mock, &mut sub, parent, &block).await,
                );
            }
            assert_eq!(requested_blocks(&mock).await, vec![*block.hash(); 3], "corrupt: {corrupt}");
            assert_eq!(errors, 1, "corrupt: {corrupt}");
            assert_eq!(logged.naming(200, *block.hash()), 1, "corrupt: {corrupt}");

            // A peer's copy doesn't revive the left block: a valid one is unrequested, an
            // invalid one bans its sender; neither asks for it.
            let before = applied_at(&manager, 200).await;
            let valid = NetworkMessage::Block(block.block().clone()).into();
            let out = manager
                .handle_message(
                    crate::network::PeerRef::mock(test_socket_address(1), 1),
                    valid,
                    &network,
                )
                .await;
            assert!(out.unwrap().is_empty(), "corrupt: {corrupt}");
            assert_eq!(applied_at(&manager, 200).await, before, "corrupt: {corrupt}");
            let invalid = Block {
                header: block.block().header,
                txdata: vec![],
            };
            let invalid = NetworkMessage::Block(invalid).into();
            let out = manager
                .handle_message(
                    crate::network::PeerRef::mock(test_socket_address(2), 1),
                    invalid,
                    &network,
                )
                .await;
            assert!(out.unwrap().is_empty(), "corrupt: {corrupt}");
            assert_eq!(mock.banned_peers().await, vec![test_socket_address(2)]);
            assert_eq!(requested_blocks(&mock).await.len(), 3, "corrupt: {corrupt}");
        }

        async fn applied_at(manager: &TestBlocksManager, height: u32) -> usize {
            let processed = manager.wallet.read().await.processed_blocks();
            let applied = processed.lock().await.iter().filter(|(_, h)| *h == height).count();
            applied
        }

        #[tokio::test]
        async fn missing() {
            reapply(false).await;
        }

        #[tokio::test]
        async fn corrupt() {
            reapply(true).await;
        }
    }
}
