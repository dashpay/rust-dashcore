//! Blocks manager for parallel sync.
//!
//! Downloads blocks that matched wallet filters and processes them in height order.
//! Subscribes to BlockNeeded events and emits BlockProcessed events.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::sync::RwLock;

use super::pipeline::BlocksPipeline;
use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::storage::{BlockHeaderStorage, BlockStorage};
use crate::sync::{BlocksProgress, SyncEvent, SyncManager, SyncState};
use crate::types::HashedBlock;
use dashcore::{Block, OutPoint, Txid};
use key_wallet_manager::{BlockProcessingResult, WalletId, WalletInterface};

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
        }
    }

    pub(super) async fn send_pending(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        self.pipeline.send_pending(network).await?;
        Ok(())
    }

    /// Process buffered blocks in height order.
    ///
    /// Uses the pipeline's height-ordering logic to ensure blocks are processed
    /// in the correct sequence.
    pub(super) async fn process_buffered_blocks(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        // Process blocks in height order using pipeline's ordering logic
        while let Some((block, height, interested)) = self.pipeline.take_next_ordered_block() {
            let hash = *block.hash();

            // Process the block only for the wallets whose filter matched it.
            // Already-synced wallets that did not match are not touched.
            let result = self.apply_block(&block, height, &interested).await;

            self.progress.add_processed(1);
            if result.relevant_tx_count() > 0 {
                self.progress.add_relevant(1);
            }
            // Collect confirmed txids before moving new_scripts out of result
            let confirmed_txids: Vec<_> = result.relevant_txids().cloned().collect();
            self.progress.update_last_processed(height);

            events.push(SyncEvent::BlockProcessed {
                block_hash: hash,
                height,
                wallets: interested,
                new_scripts: result.new_scripts,
                confirmed_txids,
                spent_outpoints: spent_outpoints(block.block()),
            });

            events.extend(self.reapply_blocks(result.reapply_heights).await?);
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

    async fn apply_block(
        &mut self,
        block: &HashedBlock,
        height: u32,
        wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult {
        let hash = *block.hash();
        let mut wallet = self.wallet.write().await;
        let result = wallet.process_block_for_wallets(block.block(), hash, height, wallets).await;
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
        result
    }

    /// Re-applies stored blocks to the wallets in `reapply`, returning a
    /// `BlockProcessed` per pass so the filters manager learns the scripts each
    /// pass derived, in the order the passes ran.
    async fn reapply_blocks(
        &mut self,
        reapply: BTreeMap<WalletId, BTreeSet<u32>>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();
        let mut queue: BTreeSet<(u32, WalletId)> = reapply
            .into_iter()
            .flat_map(|(wallet_id, heights)| heights.into_iter().map(move |h| (h, wallet_id)))
            .collect();
        while let Some((height, wallet_id)) = queue.pop_first() {
            let Some(block) = self.block_storage.read().await.load_block(height).await? else {
                tracing::warn!("Cannot re-apply block at height {}: not in storage", height);
                continue;
            };
            let wallets = BTreeSet::from([wallet_id]);
            let result = self.apply_block(&block, height, &wallets).await;
            let confirmed_txids = result.relevant_txids().cloned().collect();
            queue.extend(
                result.reapply_heights.into_iter().flat_map(|(wallet_id, heights)| {
                    heights.into_iter().map(move |h| (h, wallet_id))
                }),
            );
            events.push(SyncEvent::BlockProcessed {
                block_hash: *block.hash(),
                height,
                // No scan asked for this pass, so it ends no wait.
                wallets: BTreeSet::new(),
                new_scripts: result.new_scripts,
                confirmed_txids,
                spent_outpoints: spent_outpoints(block.block()),
            });
        }
        Ok(events)
    }
}

/// Returns every outpoint `block` spends, with the transaction that spends it. The input of a
/// coinbase names no coin.
fn spent_outpoints(block: &Block) -> Arc<[(OutPoint, Txid)]> {
    block
        .txdata
        .iter()
        .filter(|tx| !tx.is_coin_base())
        .flat_map(|tx| {
            let txid = tx.txid();
            tx.input.iter().map(move |input| (input.previous_output, txid))
        })
        .collect()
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
mod tests {
    use super::*;
    use crate::error::{StorageError, SyncError};
    use crate::network::MessageType;
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentBlockStorage, StorageManager,
    };
    use crate::sync::{ManagerIdentifier, SyncEvent, SyncManagerProgress};
    use crate::test_utils::{get_block, test_socket_address, MockNetworkManager};
    use crate::types::HashedBlock;
    use test_case::test_case;

    use dashcore::network::message::NetworkMessage;
    use dashcore::{Address, Block, BlockHash, Network, Transaction};
    use key_wallet_manager::test_utils::{MockWallet, NonMatchingMockWallet, MOCK_WALLET_ID};
    use key_wallet_manager::FilterMatchKey;
    use std::collections::{BTreeMap, BTreeSet};

    type TestBlocksManager =
        BlocksManager<PersistentBlockHeaderStorage, PersistentBlockStorage, MockWallet>;
    type TestSyncManager = dyn SyncManager;

    async fn create_test_manager() -> TestBlocksManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        BlocksManager::new(wallet, storage.block_headers(), storage.blocks()).await
    }

    /// A storage corruption met while reading a stored block is reported, both when the wallet
    /// asks to re-apply it and when it is needed again.
    #[test_case(Some(200), 2_100; "reapply")]
    #[test_case(None, 200; "needed block")]
    #[tokio::test]
    async fn test_corrupted_block_storage_is_reported(reapply: Option<u32>, needed: u32) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        if let Some(height) = reapply {
            wallet.set_reapply_heights(needed, BTreeSet::from([height]));
        }
        let mut manager: TestBlocksManager = BlocksManager::new(
            Arc::new(RwLock::new(wallet)),
            storage.block_headers(),
            storage.blocks(),
        )
        .await;
        {
            let blocks = storage.blocks();
            let mut blocks = blocks.write().await;
            for height in [200, 1_100, 2_100] {
                blocks.store_block(height, HashedBlock::dummy(height, vec![])).await.unwrap();
            }
        }
        storage.corrupt_file("blocks/segment_000000.dat");
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let result = manager
            .handle_sync_event(
                &SyncEvent::BlocksNeeded {
                    blocks: BTreeMap::from([(
                        FilterMatchKey::new(needed, *HashedBlock::dummy(needed, vec![]).hash()),
                        BTreeSet::from([MOCK_WALLET_ID]),
                    )]),
                },
                &network,
            )
            .await;

        assert!(matches!(result, Err(SyncError::Storage(StorageError::Corruption(_)))));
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
        }
    }

    #[tokio::test]
    async fn test_blocks_manager_handle_blocks_needed_event() {
        let mut manager = create_test_manager().await;
        manager.progress.set_state(SyncState::Synced);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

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

        let invalid = Block::dummy(100, vec![]);
        let hash = invalid.block_hash();
        manager.handle_sync_event(&blocks_needed(100, hash), &network).await.unwrap();
        assert_eq!(mock.sent_messages().await, vec![get_block(hash)]);

        let peer = test_socket_address(1);
        let events = manager
            .handle_message(peer, NetworkMessage::Block(invalid).into(), &network)
            .await
            .unwrap();
        assert!(events.is_empty());
        assert_eq!(mock.banned_peers().await, vec![peer]);
        assert_eq!(mock.sent_messages().await, vec![get_block(hash), get_block(hash)]);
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

    fn spends(events: &[SyncEvent]) -> Vec<(OutPoint, Txid)> {
        events
            .iter()
            .flat_map(|event| match event {
                SyncEvent::BlockProcessed {
                    spent_outpoints,
                    ..
                } => spent_outpoints.to_vec(),
                _ => Vec::new(),
            })
            .collect()
    }

    #[tokio::test]
    async fn test_processed_block_reports_the_spends_of_irrelevant_transactions() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let wallet = Arc::new(RwLock::new(NonMatchingMockWallet::new()));
        let mut manager =
            BlocksManager::new(wallet, storage.block_headers(), storage.blocks()).await;
        let address = Address::dummy(Network::Regtest, 7);
        let [first, second] = [0..2, 2..3].map(|ids| Transaction::dummy(&address, ids, &[1_000]));
        let expected = [
            (first.input[0].previous_output, first.txid()),
            (first.input[1].previous_output, first.txid()),
            (second.input[0].previous_output, second.txid()),
        ];
        let coinbase = Transaction::dummy_coinbase(&address, 1_000);
        let block = HashedBlock::dummy(100, vec![coinbase, first, second]);
        manager.pipeline.add_from_storage(block, 100, BTreeSet::from([MOCK_WALLET_ID]));

        let events = manager.process_buffered_blocks().await.unwrap();

        assert!(matches!(
            &events[..],
            [SyncEvent::BlockProcessed { confirmed_txids, .. }] if confirmed_txids.is_empty()
        ));
        assert_eq!(spends(&events), expected);
    }

    /// A re-application reports its own `BlockProcessed` with the scripts it
    /// derived, but no wallet, and does not count as another processed block.
    #[tokio::test]
    async fn test_process_buffered_blocks_reapplies_requested_stored_block() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut wallet = MockWallet::new();
        wallet.set_reapply_heights(100, BTreeSet::from([200]));
        let derived = Address::dummy(Network::Regtest, 7);
        wallet.set_derived_addresses(200, vec![derived.clone()]);
        let reapplied = Transaction::dummy(&derived, 0..1, &[1_000]);
        let wallet = Arc::new(RwLock::new(wallet));
        let mut manager: TestBlocksManager =
            BlocksManager::new(wallet.clone(), storage.block_headers(), storage.blocks()).await;
        manager.progress.set_state(SyncState::Syncing);

        manager
            .block_storage
            .write()
            .await
            .store_block(200, HashedBlock::dummy(200, vec![reapplied.clone()]))
            .await
            .unwrap();
        manager.pipeline.add_from_storage(
            HashedBlock::dummy(100, vec![]),
            100,
            BTreeSet::from([MOCK_WALLET_ID]),
        );

        let events = manager.process_buffered_blocks().await.unwrap();
        assert_eq!(spends(&events), [(reapplied.input[0].previous_output, reapplied.txid())]);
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
            vec![(100, &wallets, &BTreeMap::new()), (200, &BTreeSet::new(), &derived_scripts)]
        );

        let processed = wallet.read().await.processed_blocks();
        let heights: Vec<u32> = processed.lock().await.iter().map(|(_, h)| *h).collect();
        assert_eq!(heights, vec![100, 200]);
        assert_eq!(manager.progress.processed(), 1);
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
    /// per-block wallet routing, and the `filters_sync_complete` flag, and
    /// moves any in-flight `getdata`s back to pending so the next
    /// `send_pending` reissues them. Without this preservation, blocks waiting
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
        );

        manager.on_disconnect();

        assert!(!manager.pipeline.is_complete(), "downloaded buffer must survive on_disconnect");
        assert!(manager.filters_sync_complete);
    }
}
