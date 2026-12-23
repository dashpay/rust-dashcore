//! CoinJoin gap-limit discovery repros against the real filter → block →
//! wallet pipeline (`FiltersManager` + `BlockMatchTracker` + a real
//! `WalletManager<ManagedWalletInfo>` with a CoinJoin account).
//!
//! Background: a wallet with dense CoinJoin usage (dozens of consecutive
//! external indices funded per block) historically stalled at
//! `highest_used = 59` (initial 30-address watch window + one gap-limit
//! extension) because a matched block was applied to a wallet exactly once —
//! the `BlockMatchTracker` gate was keyed by `(wallet, block)`, not
//! `(wallet, address)` — so outputs paying addresses derived *from that same
//! block's matches* were never re-tested. PR #820 fixed the in-flight part:
//! `rescan_batch` now re-queues already-processed blocks of ACTIVE batches
//! against newly derived scripts, to a fixpoint.
//!
//! These tests pin the fixed behaviour:
//!
//! 1. [`coinjoin_gap_limit_dense_same_batch_recovers`] — the empirical
//!    stall-at-59 shape (two dense blocks in one batch). GREEN since #820;
//!    kept as a regression guard.
//! 2. [`coinjoin_gap_limit_inversion_within_batch_recovers`] — a gap-window
//!    output in an EARLIER block of the SAME (still-active) batch is
//!    recovered by the commit-time rescan. GREEN since #820.
//! 3. [`coinjoin_rescan_skips_blocks_applied_after_the_scripts`] — the
//!    rescan re-applies only blocks whose last pass predates the matching
//!    scripts.
//! 4. [`provider_wallet_rescans_only_untested_outpoints`] — a rescan matches a
//!    batch only against the UTXO outpoints it was never matched against.
//! 5. [`provider_wallet_rescan_prefers_an_untested_outpoint_over_an_older_script`]
//!    — an untested outpoint re-applies a block even when an older script
//!    group also matches it.
//! 6. [`coinjoin_scripts_derived_in_one_batch_find_blocks_in_the_next`] —
//!    scripts derived by the lowest batch are deferred to the next batch and
//!    still find its blocks before it commits.
//! 7. [`a_pass_queued_over_an_account_rescan_does_not_hide_its_block`] — a block
//!    applied just before an account is added is applied again by the rescan.
//!
//! Each test drives the manager exactly the way the production event loop
//! does: `try_process_batch` → `BlocksNeeded` → (blocks-manager stand-in)
//! `WalletInterface::process_block_for_wallets` → `BlockProcessed` (with the
//! wallet's freshly derived scripts) → `handle_sync_event` → commit-time
//! rescan, iterated to quiescence. Deterministic: fixed mnemonic, synthetic
//! blocks, real BIP-158 filters, no network.

use super::tests::anchor_headers_at;
use super::*;
use crate::storage::{
    DiskStorageManager, PersistentBlockHeaderStorage, PersistentFilterHeaderStorage,
    PersistentFilterStorage, StorageManager,
};
use crate::sync::filters::lookback::SCRIPT_LOOKBACK;
use crate::test_utils::{test_socket_address, MockNetworkManager};
use dashcore::address::Payload;
use dashcore::bip158::BlockFilterWriter;
use dashcore::consensus::encode::serialize;
use dashcore::hash_types::FilterHeader;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::CFilter;
use dashcore::{
    Address, Block, BlockHash, Network, OutPoint, Transaction, TxIn, TxOut, Txid, Witness,
};
use key_wallet::account::{AccountType, ManagedAccountTrait, StandardAccountType};
use key_wallet::managed_account::address_pool::DEFAULT_COINJOIN_GAP_LIMIT;
use key_wallet::managed_account::address_pool::DEFAULT_EXTERNAL_GAP_LIMIT;
use key_wallet::managed_account::address_pool::{AddressPool, AddressPoolType};
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::managed_account_operations::ManagedAccountOperations;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::ChildIndex;
use key_wallet_manager::test_utils::{coinjoin_external_addresses, external_addresses};
use key_wallet_manager::WalletManager;
use std::ops::Range;
use std::slice;
use test_case::test_case;

/// Deterministic test wallet seed (standard BIP-39 test vector mnemonic).
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// CoinJoin-denomination-shaped output value (0.001 DASH + per-round fee).
/// The matcher is purely script-based; the value is for realism only.
const DENOMINATION: u64 = 100_001;

/// The initial CoinJoin watch window is `0..G`. Every funded index range
/// below is expressed relative to `G` so the tests keep pinning the
/// beyond-the-window shapes they were written for even when the default gap
/// changes (it moved 30 -> 100 in #868, which would otherwise have silently
/// turned the cross-commit repro into a trivially-green test).
const G: usize = DEFAULT_COINJOIN_GAP_LIMIT as usize;

type CjFiltersManager = FiltersManager<
    PersistentBlockHeaderStorage,
    PersistentFilterHeaderStorage,
    PersistentFilterStorage,
    WalletManager<ManagedWalletInfo>,
>;

/// Real wallet manager with one seed wallet (Default accounts incl. CoinJoin
/// account 0, external pool pre-generated to `DEFAULT_COINJOIN_GAP_LIMIT`),
/// wired into a `FiltersManager` over temp-dir storage.
async fn setup() -> (CjFiltersManager, Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId) {
    let (mut manager, wallet, wallet_id) = new_manager().await;
    manager.set_state(SyncState::Syncing);
    (manager, wallet, wallet_id)
}

/// A filters manager as the client creates it, over empty storage, for the wallet of
/// `TEST_MNEMONIC`.
async fn new_manager() -> (CjFiltersManager, Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId)
{
    let mut wm = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
    let wallet_id = wm
        .create_wallet_from_mnemonic(TEST_MNEMONIC, 0, WalletAccountCreationOptions::Default)
        .expect("create deterministic test wallet");
    let wallet = Arc::new(RwLock::new(wm));

    let storage = DiskStorageManager::with_temp_dir().await.unwrap();
    let manager = FiltersManager::new(
        Arc::clone(&wallet),
        storage.block_headers(),
        storage.filter_headers(),
        storage.filters(),
        0,
    )
    .await
    .unwrap();
    (manager, wallet, wallet_id)
}

/// The wallet's LIVE CoinJoin-account-0 External pool.
fn coinjoin_external_pool(info: &ManagedWalletInfo) -> &AddressPool {
    let account = info
        .accounts
        .coinjoin_accounts
        .get(&ChildIndex::ZERO)
        .expect("CoinJoin account 0 (Default options)");
    account
        .managed_account_type()
        .address_pools()
        .into_iter()
        .find(|p| p.pool_type() == AddressPoolType::External)
        .expect("CoinJoin External pool")
}

/// `(highest_used, highest_generated, used_count)` of the live CoinJoin
/// External pool — the discovery frontier the assertions pin.
async fn coinjoin_pool_state(
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallet_id: &WalletId,
) -> (Option<u32>, Option<u32>, usize) {
    let wm = wallet.read().await;
    let info = wm.get_wallet_info(wallet_id).expect("wallet info present");
    let pool = coinjoin_external_pool(info);
    (
        pool.highest_used(),
        pool.highest_generated(),
        pool.addresses().values().filter(|info| info.is_used()).count(),
    )
}

/// One block at `height` whose single transaction pays every address in
/// `addresses` one denomination output. Returns the block, its real BIP-158
/// filter, and the filter match key.
fn block_paying(height: u32, addresses: &[Address]) -> (Block, BlockFilter, FilterMatchKey) {
    let mut prev_txid = [0xABu8; 32];
    prev_txid[..4].copy_from_slice(&height.to_le_bytes());
    let tx = Transaction {
        version: 1,
        lock_time: 0,
        // One non-null input so the tx is not coinbase-shaped.
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from(prev_txid), 0),
            script_sig: ScriptBuf::new(),
            sequence: 0xffffffff,
            witness: Witness::new(),
        }],
        output: addresses
            .iter()
            .map(|a| TxOut {
                value: DENOMINATION,
                script_pubkey: a.script_pubkey(),
            })
            .collect(),
        special_transaction_payload: None,
    };
    let block = Block::dummy(height, vec![tx]);
    let filter = BlockFilter::dummy(&block);
    let key = FilterMatchKey::new(height, block.block_hash());
    (block, filter, key)
}

/// The filter of `block` with `elements` added to its output scripts, the way
/// Dash Core adds a `ProRegTx`'s collateral outpoint.
fn filter_with_elements(block: &Block, elements: &[Vec<u8>]) -> BlockFilter {
    let mut content = Vec::new();
    let mut writer = BlockFilterWriter::new(&mut content, block);
    writer.add_output_scripts();
    for element in elements {
        writer.add_element(element);
    }
    writer.finish().expect("write test filter");
    BlockFilter::new(&content)
}

/// Drive the production event loop to quiescence: consume `BlocksNeeded` by
/// processing the named blocks through the real wallet (the blocks-manager's
/// job), feed the resulting `BlockProcessed` events (carrying the wallet's
/// freshly derived scripts) back into the filters manager, and repeat until
/// no more blocks are requested. Blocks are processed in height order, like
/// the real `BlocksPipeline`, and the manager ticks once per round. Returns how
/// often each block was applied.
async fn drive_to_quiescence(
    manager: &mut CjFiltersManager,
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    blocks: &HashMap<BlockHash, Block>,
    initial_events: Vec<SyncEvent>,
) -> HashMap<BlockHash, usize> {
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

    let mut passes: HashMap<BlockHash, usize> = HashMap::new();
    let mut events = initial_events;
    for _round in 0..64 {
        events.extend(manager.tick(&network).await.expect("tick"));
        let mut pending: BTreeMap<(u32, BlockHash), BTreeSet<WalletId>> = BTreeMap::new();
        for event in events.drain(..) {
            if let SyncEvent::BlocksNeeded {
                blocks: needed,
            } = event
            {
                for (key, wallets) in needed {
                    pending.entry((key.height(), *key.hash())).or_default().extend(wallets);
                }
            }
        }
        if pending.is_empty() {
            return passes;
        }

        let mut next_events = Vec::new();
        for ((height, block_hash), wallets) in pending {
            let block = blocks.get(&block_hash).expect("BlocksNeeded for an unknown test block");
            let event = process_block(wallet, wallets, block, height).await;
            *passes.entry(block_hash).or_default() += 1;
            next_events
                .extend(manager.handle_sync_event(&event, &network).await.expect("BlockProcessed"));
        }
        events = next_events;
    }
    panic!("drive_to_quiescence did not settle within 64 rounds — runaway rescan loop?");
}

/// The empirical dense stall shape (stall-at-59 under the original gap of
/// 30): block A funds CoinJoin External indices 0..=51, the NEXT block funds
/// 52..=G+39 — the tail extends a full window past the initial one, so
/// discovery must climb through at least one gap extension. Before PR #820
/// the `(wallet, block)` gate stopped discovery at the first extension; the
/// commit-time fixpoint rescan now climbs the whole dense range. Regression
/// guard for #820.
#[tokio::test]
async fn coinjoin_gap_limit_dense_same_batch_recovers() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, (G + 40) as u32);

    let (highest_used, highest_generated, _) = coinjoin_pool_state(&wallet, &wallet_id).await;
    assert_eq!(highest_used, None, "fresh wallet must have no used CoinJoin indices");
    assert_eq!(
        highest_generated,
        Some(DEFAULT_COINJOIN_GAP_LIMIT - 1),
        "fresh wallet must watch exactly the initial CoinJoin gap window"
    );

    let (block_a, filter_a, key_a) = block_paying(10, &addresses[0..=51]);
    let (block_b, filter_b, key_b) = block_paying(11, &addresses[52..=(G + 39)]);
    let blocks: HashMap<BlockHash, Block> =
        HashMap::from([(block_a.block_hash(), block_a), (block_b.block_hash(), block_b)]);

    let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_a, filter_a), (key_b, filter_b)]));
    batch.mark_verified();
    manager.active_batches.insert(0, batch);
    manager.progress.update_stored_height(99);

    let initial_events = manager.try_process_batch().await.unwrap();
    drive_to_quiescence(&mut manager, &wallet, &blocks, initial_events).await;

    let (highest_used, _, used_count) = coinjoin_pool_state(&wallet, &wallet_id).await;
    assert_eq!(
        highest_used,
        Some((G + 39) as u32),
        "dense same-batch CoinJoin range must be fully discovered via the commit-time \
         fixpoint rescan (PR #820); a stall at the first gap extension means the \
         (wallet, block) once-per-block gate regressed. used_count={used_count}"
    );
    assert_eq!(used_count, G + 40, "every funded index 0..=G+39 must be marked used");
}

/// Height inversion INSIDE one active batch: indices G+10..=G+21 (beyond the
/// initial watch window) are funded at height 10, in-window indices 0..=29
/// only at height 20. The initial scan cannot see block A (nothing watched
/// matches it), but once block B's processing extends the window past G+21
/// the commit-time rescan re-tests block A's filter and recovers it. GREEN
/// since #820.
#[tokio::test]
async fn coinjoin_gap_limit_inversion_within_batch_recovers() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, (G + 22) as u32);

    let (block_a, filter_a, key_a) = block_paying(10, &addresses[(G + 10)..=(G + 21)]);
    let (block_b, filter_b, key_b) = block_paying(20, &addresses[0..=29]);
    let blocks: HashMap<BlockHash, Block> =
        HashMap::from([(block_a.block_hash(), block_a), (block_b.block_hash(), block_b)]);

    let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_a, filter_a), (key_b, filter_b)]));
    batch.mark_verified();
    manager.active_batches.insert(0, batch);
    manager.progress.update_stored_height(99);

    let initial_events = manager.try_process_batch().await.unwrap();
    drive_to_quiescence(&mut manager, &wallet, &blocks, initial_events).await;

    let (highest_used, _, used_count) = coinjoin_pool_state(&wallet, &wallet_id).await;
    assert_eq!(
        highest_used,
        Some((G + 21) as u32),
        "a gap-window output in an earlier block of the SAME active batch must be \
         recovered by the commit-time rescan (PR #820). used_count={used_count}"
    );
}

/// Block A pays G+2 in its first transaction and index 5 in its second. Using
/// index 5 derives G+2, and the same application checks the block again, so A
/// is applied once. Block B pays index 1 and G+3 and is applied after A derived
/// G+3, so its first pass already credited G+3 and the rescan must not apply it again.
#[tokio::test]
async fn coinjoin_rescan_skips_blocks_applied_after_the_scripts() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, (G + 4) as u32);

    let (pays_g2, _, _) = block_paying(10, &[addresses[G + 2].clone()]);
    let (pays_5, _, _) = block_paying(11, &[addresses[5].clone()]);
    let block_a = Block::dummy(10, vec![pays_g2.txdata[0].clone(), pays_5.txdata[0].clone()]);
    let (filter_a, key_a) =
        (BlockFilter::dummy(&block_a), FilterMatchKey::new(10, block_a.block_hash()));
    let (block_b, filter_b, key_b) =
        block_paying(20, &[addresses[1].clone(), addresses[G + 3].clone()]);
    let (hash_a, hash_b) = (block_a.block_hash(), block_b.block_hash());
    let blocks: HashMap<BlockHash, Block> = HashMap::from([(hash_a, block_a), (hash_b, block_b)]);

    let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_a, filter_a), (key_b, filter_b)]));
    batch.mark_verified();
    manager.active_batches.insert(0, batch);
    manager.progress.update_stored_height(99);

    let initial_events = manager.try_process_batch().await.unwrap();
    let passes = drive_to_quiescence(&mut manager, &wallet, &blocks, initial_events).await;

    let (highest_used, _, used_count) = coinjoin_pool_state(&wallet, &wallet_id).await;
    assert_eq!(highest_used, Some((G + 3) as u32));
    assert_eq!(used_count, 4, "indices 1, 5, G+2 and G+3 must all be credited");
    let balance = wallet.read().await.get_wallet_balance(&wallet_id).expect("balance");
    assert_eq!(balance.confirmed(), 4 * DENOMINATION);
    assert_eq!(passes.get(&hash_a), Some(&1), "A credits the scripts it derived itself");
    assert_eq!(passes.get(&hash_b), Some(&1), "B was applied after G+3 was derived");
}

/// Runs one batch of `blocks` at `batch_start` through scan, block passes and
/// commit, returning how often each block was applied.
async fn run_batch(
    manager: &mut CjFiltersManager,
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    batch_start: u32,
    blocks: Vec<(Block, BlockFilter, FilterMatchKey)>,
) -> HashMap<BlockHash, usize> {
    let batch_end = batch_start + 99;
    let filters = blocks.iter().map(|(_, filter, key)| (key.clone(), filter.clone())).collect();
    let mut batch = FiltersBatch::new(batch_start, batch_end, filters);
    batch.mark_verified();
    manager.active_batches.insert(batch_start, batch);
    manager.progress.update_stored_height(batch_end);

    let blocks = blocks.into_iter().map(|(block, _, _)| (block.block_hash(), block)).collect();
    let initial_events = manager.try_process_batch().await.unwrap();
    let passes = drive_to_quiescence(manager, wallet, &blocks, initial_events).await;
    assert!(!manager.active_batches.contains_key(&batch_start), "the batch must commit");
    passes
}

/// A provider wallet watches every UTXO outpoint, which a `ProRegTx` adds to
/// its block's filter as collateral. A rescan matches a batch only against the
/// outpoints the batch was never matched against, so a block is not applied
/// again for an outpoint its pass already knew.
#[tokio::test]
async fn provider_wallet_rescans_only_untested_outpoints() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, 7);

    // Batch 0: A creates the outpoint the later batches refer to.
    let (block_a, filter_a, key_a) = block_paying(10, &[addresses[5].clone()]);
    let outpoint_a = serialize(&OutPoint::new(block_a.txdata[0].txid(), 0));
    run_batch(&mut manager, &wallet, 0, vec![(block_a, filter_a, key_a)]).await;
    let elements = wallet.read().await.monitored_filter_elements_for(&wallet_id);
    assert!(elements.contains(&outpoint_a), "a provider wallet watches its UTXO outpoints");

    // Batch 1: B creates an outpoint without deriving an address, and E matches
    // only that outpoint. Only the commit-time reconcile can find E.
    let b = block_paying(110, &[addresses[2].clone()]);
    let outpoint_b = serialize(&OutPoint::new(b.0.txdata[0].txid(), 0));
    let (block_e, _, key_e) = block_paying(130, &[]);
    let filter_e = filter_with_elements(&block_e, &[outpoint_b]);
    let hash_e = block_e.block_hash();
    let passes = run_batch(&mut manager, &wallet, 100, vec![b, (block_e, filter_e, key_e)]).await;
    assert_eq!(passes.get(&hash_e), Some(&1), "E matches only the outpoint B created");

    // Batch 2 is scanned with A's outpoint, so C's pass knows it. D derives an
    // address, which rescans the batch before it commits.
    let (block_c, _, key_c) = block_paying(210, &[addresses[1].clone()]);
    let filter_c = filter_with_elements(&block_c, &[outpoint_a]);
    let hash_c = block_c.block_hash();
    let d = block_paying(220, &[addresses[6].clone()]);
    let passes = run_batch(&mut manager, &wallet, 200, vec![(block_c, filter_c, key_c), d]).await;
    assert_eq!(passes.get(&hash_c), Some(&1), "C already knew A's outpoint");
}

/// Block X pays index G+3, which block A derived in an earlier pass, so X's
/// pass already credited it. X's filter also carries the outpoint that block Z
/// creates after X's pass. The rescan matches both, and the outpoint must win:
/// X is applied again, since no pass of X saw that outpoint.
#[tokio::test]
async fn provider_wallet_rescan_prefers_an_untested_outpoint_over_an_older_script() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, (G + 4) as u32);

    let a = block_paying(10, &[addresses[5].clone()]);
    let z = block_paying(30, &[addresses[2].clone()]);
    let outpoint_z = serialize(&OutPoint::new(z.0.txdata[0].txid(), 0));
    let (block_x, _, key_x) = block_paying(20, &[addresses[1].clone(), addresses[G + 3].clone()]);
    let filter_x = filter_with_elements(&block_x, &[outpoint_z]);
    let hash_x = block_x.block_hash();

    let passes = run_batch(&mut manager, &wallet, 0, vec![a, (block_x, filter_x, key_x), z]).await;
    assert_eq!(passes.get(&hash_x), Some(&2), "X never saw the outpoint Z created");
}

/// Block A in the first batch pays index 5 and G+4, which derives the window
/// up to 2G+4. The next batch was scanned before that, and its blocks pay G+2
/// and G+6. Both are found by the deferred rescan, and every block is applied once.
#[tokio::test]
async fn coinjoin_scripts_derived_in_one_batch_find_blocks_in_the_next() {
    let (mut manager, wallet, wallet_id) = setup().await;
    let addresses = coinjoin_external_addresses(&*wallet.read().await, &wallet_id, (G + 7) as u32);

    let (block_a, filter_a, key_a) =
        block_paying(10, &[addresses[5].clone(), addresses[G + 4].clone()]);
    let (block_b, filter_b, key_b) = block_paying(120, &[addresses[G + 6].clone()]);
    let (block_c, filter_c, key_c) = block_paying(150, &[addresses[G + 2].clone()]);
    let blocks: HashMap<BlockHash, Block> =
        [block_a, block_b, block_c].into_iter().map(|block| (block.block_hash(), block)).collect();

    let mut batch = FiltersBatch::new(0, 99, HashMap::from([(key_a, filter_a)]));
    batch.mark_verified();
    manager.active_batches.insert(0, batch);
    let mut batch =
        FiltersBatch::new(100, 199, HashMap::from([(key_b, filter_b), (key_c, filter_c)]));
    batch.mark_verified();
    manager.active_batches.insert(100, batch);
    manager.progress.update_stored_height(199);

    let initial_events = manager.try_process_batch().await.unwrap();
    let passes = drive_to_quiescence(&mut manager, &wallet, &blocks, initial_events).await;

    let (highest_used, _, used_count) = coinjoin_pool_state(&wallet, &wallet_id).await;
    assert_eq!(highest_used, Some((G + 6) as u32));
    assert_eq!(used_count, 4, "indices 5, G+2, G+4 and G+6 must all be credited");
    let balance = wallet.read().await.get_wallet_balance(&wallet_id).expect("balance");
    assert_eq!(balance.confirmed(), 4 * DENOMINATION);
    assert_eq!(passes.len(), 3);
    assert!(passes.values().all(|count| *count == 1), "each block is applied once: {passes:?}");
    assert!(manager.active_batches.is_empty(), "both batches commit");
    assert_eq!(manager.progress.committed_height(), 199);
}

const BIP44: AccountType = AccountType::Standard {
    index: ChildIndex::ZERO,
    standard_account_type: StandardAccountType::BIP44Account,
};

/// Stores the headers and filters at `heights`, all empty but `matched`.
async fn store_chain(
    manager: &CjFiltersManager,
    heights: Range<u32>,
    matched: &[(BlockFilter, FilterMatchKey)],
) {
    anchor_headers_at(&manager.header_storage, heights.start, heights.len() as u32).await;
    let mut filters = manager.filter_storage.write().await;
    for height in heights {
        let stored = matched
            .iter()
            .find(|(_, key)| key.height() == height)
            .map_or_else(|| BlockFilter::new(&[0; 32]), |(filter, _)| filter.clone());
        filters.store_filter(height, &stored.content).await.unwrap();
    }
}

/// Applies `block` to `wallets` and returns the `BlockProcessed` event the blocks
/// manager reports for it.
async fn process_block(
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallets: impl IntoIterator<Item = WalletId>,
    block: &Block,
    height: u32,
) -> SyncEvent {
    let wallets: BTreeSet<_> = wallets.into_iter().collect();
    let hash = block.block_hash();
    let result =
        wallet.write().await.process_block_for_wallets(block, hash, height, &wallets).await;
    let confirmed_txids = result.relevant_txids().cloned().collect();
    SyncEvent::BlockProcessed {
        block_hash: hash,
        height,
        wallets,
        new_scripts: result.new_scripts,
        confirmed_txids,
    }
}

const GAP: usize = DEFAULT_EXTERNAL_GAP_LIMIT as usize;

/// Adds a second wallet (BIP-39 test vector) to `manager`, as a host does at runtime.
fn add_second_wallet(manager: &mut WalletManager<ManagedWalletInfo>) -> WalletId {
    let mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let options = WalletAccountCreationOptions::Default;
    manager.create_wallet_from_mnemonic(mnemonic, 0, options).expect("second wallet")
}

/// Whether `events` report the filters synced.
fn completes(events: &[SyncEvent]) -> bool {
    events.iter().any(|event| matches!(event, SyncEvent::FiltersSyncComplete { .. }))
}

/// Returns the blocks `events` ask for, with the wallets each is asked for.
fn needed(events: &[SyncEvent]) -> BTreeMap<FilterMatchKey, BTreeSet<WalletId>> {
    let mut needed: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for event in events {
        if let SyncEvent::BlocksNeeded {
            blocks,
        } = event
        {
            for (block, wallets) in blocks {
                needed.entry(block.clone()).or_default().extend(wallets);
            }
        }
    }
    needed
}

/// A filters manager over a real wallet, with the blocks a test keeps, named by their keys.
struct Rig {
    manager: CjFiltersManager,
    wallet: Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    network: Arc<dyn NetworkManager>,
    blocks: HashMap<BlockHash, Block>,
    filters: Vec<(BlockFilter, FilterMatchKey)>,
    /// The wallet of `TEST_MNEMONIC`.
    a: WalletId,
}

impl Rig {
    async fn new() -> Self {
        let (manager, wallet, a) = new_manager().await;
        Self {
            manager,
            wallet,
            network: Arc::new(MockNetworkManager::new()),
            blocks: HashMap::new(),
            filters: vec![],
            a,
        }
    }

    async fn addresses(&self, count: usize) -> Vec<Address> {
        external_addresses(&*self.wallet.read().await, &self.a, BIP44, count as u32)
    }

    /// Keeps `block` for the passes. Its filter matches its outputs and `elements`.
    fn keep(&mut self, height: u32, block: Block, elements: &[Vec<u8>]) -> FilterMatchKey {
        let key = FilterMatchKey::new(height, block.block_hash());
        self.filters.push((filter_with_elements(&block, elements), key.clone()));
        self.blocks.insert(*key.hash(), block);
        key
    }

    /// Keeps a block at `height` that pays `addresses`.
    fn block(&mut self, height: u32, addresses: &[Address]) -> FilterMatchKey {
        self.keep(height, block_paying(height, addresses).0, &[])
    }

    /// Stores the chain over `heights` with the filters of the kept blocks, then restarts.
    async fn start(&mut self, heights: Range<u32>) -> Vec<SyncEvent> {
        store_chain(&self.manager, heights, &self.filters).await;
        self.restart().await
    }

    /// Replaces the manager with one built over the same storage.
    async fn reopen(&mut self) {
        self.manager = FiltersManager::new(
            Arc::clone(&self.wallet),
            Arc::clone(&self.manager.header_storage),
            Arc::clone(&self.manager.filter_header_storage),
            Arc::clone(&self.manager.filter_storage),
            0,
        )
        .await
        .unwrap();
    }

    /// Reopens the manager and reports the tip to it.
    async fn restart(&mut self) -> Vec<SyncEvent> {
        self.reopen().await;
        let tip_height = self.manager.progress.target_height();
        self.handle(&SyncEvent::FilterHeadersSyncComplete {
            tip_height,
        })
        .await
    }

    /// Asserts that `events` report the filters complete only when no wallet is behind and
    /// no script waits for its lookback: they ask for no block, and neither does the next tick.
    async fn checked(&mut self, events: Vec<SyncEvent>) -> Vec<SyncEvent> {
        if completes(&events) {
            let committed = self.manager.progress.committed_height();
            assert!(self.wallet.read().await.wallets_behind(committed).is_empty());
            assert!(needed(&events).is_empty());
            assert!(self.manager.tick(&self.network).await.unwrap().is_empty());
        }
        events
    }

    async fn tick(&mut self) -> Vec<SyncEvent> {
        let events = self.manager.tick(&self.network).await.unwrap();
        self.checked(events).await
    }

    async fn handle(&mut self, event: &SyncEvent) -> Vec<SyncEvent> {
        let events = self.manager.handle_sync_event(event, &self.network).await.unwrap();
        self.checked(events).await
    }

    /// A peer delivers the filters at `heights`, after the missing filter headers up to there,
    /// chained from genesis, are stored.
    async fn deliver(&mut self, heights: Range<u32>) -> Vec<SyncEvent> {
        let storage = Arc::clone(&self.manager.header_storage);
        let headers = storage.read().await.load_headers(0..heights.end).await.unwrap();
        let filter_headers = Arc::clone(&self.manager.filter_header_storage);
        let stored = filter_headers.read().await.get_filter_tip_height().await.unwrap();
        let (mut events, mut filter_header) = (vec![], FilterHeader::all_zeros());
        for (height, header) in (0..).zip(&headers) {
            let kept = self.filters.iter().find(|(_, key)| key.height() == height);
            let filter =
                kept.map_or_else(|| BlockFilter::new(&[0; 32]), |(filter, _)| filter.clone());
            filter_header = filter.filter_header(&filter_header);
            if stored.is_none_or(|tip| height > tip) {
                let mut storage = filter_headers.write().await;
                storage.store_filter_headers_at_height(&[filter_header], height).await.unwrap();
            }
            if !heights.contains(&height) {
                continue;
            }
            let message = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: *header.hash(),
                filter: filter.content,
            });
            let peer = test_socket_address(1);
            let handled = self.manager.handle_message(peer, message.into(), &self.network).await;
            events.extend(self.checked(handled.unwrap()).await);
        }
        events
    }

    /// Applies `block` to wallet `id` and returns the pass the blocks manager reports.
    async fn process(&self, id: WalletId, block: &FilterMatchKey) -> SyncEvent {
        process_block(&self.wallet, [id], &self.blocks[block.hash()], block.height()).await
    }

    async fn apply(&mut self, id: WalletId, block: &FilterMatchKey) -> Vec<SyncEvent> {
        let pass = self.process(id, block).await;
        self.handle(&pass).await
    }

    /// Applies the blocks `events` ask for, in height order with a tick per round, until
    /// five ticks in a row ask for none. The filters must end synced. Returns how often
    /// each block was applied.
    async fn drive(&mut self, mut events: Vec<SyncEvent>) -> BTreeMap<FilterMatchKey, usize> {
        let (mut passes, mut idle) = (BTreeMap::new(), 0);
        while idle < 5 {
            events.extend(self.tick().await);
            let asked = needed(&events);
            events.clear();
            idle += 1;
            for (block, wallets) in asked {
                idle = 0;
                let applied = passes.entry(block.clone()).or_default();
                *applied += 1;
                assert!(*applied < 64, "runaway rescan loop");
                let data = &self.blocks[block.hash()];
                let pass = process_block(&self.wallet, wallets, data, block.height()).await;
                events.extend(self.handle(&pass).await);
            }
        }
        assert_eq!(self.manager.state(), SyncState::Synced);
        passes
    }

    /// A mempool transaction pays `address`, which makes the wallet derive addresses.
    async fn receive(&self, seed: u32, address: &Address) {
        let receipt = block_paying(seed, slice::from_ref(address)).0.txdata.remove(0);
        self.wallet.write().await.process_mempool_transaction(&receipt, None).await;
    }

    async fn synced(&self, id: WalletId) -> u32 {
        self.wallet.read().await.wallet_synced_height(&id)
    }

    async fn confirmed(&self, id: WalletId) -> u64 {
        self.wallet.read().await.get_wallet_balance(&id).expect("balance").confirmed()
    }
}

/// A payment to a script a block derived after the payment's filter was committed is found
/// within [`SCRIPT_LOOKBACK`] filters below that block. The window ends at the wallet's height
/// when the last such block was reported, or at its tip if the mempool derived scripts too.
#[test_case(2 * GAP - 1, 9_001 - SCRIPT_LOOKBACK, false, true ; "at the lookback's lower end")]
#[test_case(2 * GAP - 1, 9_000 - SCRIPT_LOOKBACK, false, false ; "one below the lookback's lower end")]
#[test_case(3 * GAP - 3, 9_999, false, true ; "at the height of the later report")]
#[test_case(4 * GAP - 3, 14_000, true, true ; "above the reports, mempool scripts")]
#[tokio::test]
async fn a_lookback_reaches_below_the_block_that_derived_the_script(
    index: usize,
    height: u32,
    mempool: bool,
    found: bool,
) {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(4 * GAP).await;
    // `reveal` derives up to index `2 * GAP - 1`, `later` up to `3 * GAP - 2`, the receipt on.
    let target = rig.block(height, &[addresses[index].clone()]);
    let reveal = rig.block(9_000, &[addresses[GAP - 1].clone()]);
    let later = rig.block(13_000, &[addresses[2 * GAP - 2].clone()]);
    // A `ProRegTx` on the payment. Coins need no lookback, so only the rescan applies it.
    let coin = serialize(&OutPoint::new(rig.blocks[target.hash()].txdata[0].txid(), 0));
    let registration = rig.keep(height + 1, block_paying(height + 1, &[]).0, &[coin]);
    // With the receipt, a third batch waits to be scanned for the scripts `later` derives. Its
    // report then does not complete the scan, and the next tick looks back for both.
    let tip = 15_000 + 5_000 * u32::from(mempool);
    let chance = [addresses[2 * GAP + 1].script_pubkey().into_bytes()];
    rig.keep(17_000, Block::dummy(17_000, vec![]), &chance);
    // Restored at a saved height, the wallet reports both blocks before the first tick.
    rig.wallet.write().await.update_wallet_synced_height(&a, 4_999);
    let events = rig.start(0..tip).await;
    assert!(needed(&events).keys().eq([&reveal]));
    assert!(needed(&rig.apply(a, &reveal).await).keys().eq([&later]));
    // A report that completes the scan looks back before the filters report synced.
    let mut looked_back = rig.apply(a, &later).await;
    assert_eq!(rig.synced(a).await, 14_999);
    if mempool {
        rig.receive(16_000, &addresses[3 * GAP - 2]).await;
    }
    looked_back.extend(rig.tick().await);
    assert_eq!(needed(&looked_back).contains_key(&target), found);
    if found {
        // A wallet added while the block is in flight waits for it with its rescan.
        assert!(rig.tick().await.is_empty());
        add_second_wallet(&mut *rig.wallet.write().await);
        for _ in 0..3 {
            assert!(rig.tick().await.is_empty());
        }
        // A disconnect keeps the block in flight, and the reconnect resumes with it.
        rig.manager.stop_sync();
        assert!(rig.manager.start_sync(&rig.network).await.unwrap().is_empty());
    }
    assert_eq!(rig.manager.state() == SyncState::Synced, !found);
    let passes = rig.drive(looked_back).await;

    assert_eq!(passes.get(&registration), found.then_some(&1));
    assert_eq!(rig.confirmed(a).await, (2 + u64::from(found)) * DENOMINATION);
    assert_eq!(rig.synced(a).await, tip - 1);
}

/// Each wallet's lookback requests the blocks in its own window that pay it, whether the
/// windows share their filter loads or lie apart. `a` grows from a block, so its window ends
/// at its height when that block was reported. `b` grows from the mempool, up to its tip.
/// A block whose filter cannot be decoded for a wallet is requested for it too, by the scan
/// and by the lookback.
#[test_case(10_500, true ; "overlapping")]
#[test_case(20_500, false ; "apart")]
#[tokio::test]
async fn lookbacks_over_different_windows_keep_their_own_ranges(tip: u32, overlapping: bool) {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let mut probe = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
    let b = add_second_wallet(&mut probe);
    let a_addresses = rig.addresses(3 * GAP + 6).await;
    let b_addresses = external_addresses(&probe, &b, BIP44, 2 * GAP as u32);
    let both = [a_addresses[GAP + 5].clone(), b_addresses[GAP + 5].clone()];
    let reveal = rig.block(9_000, &[a_addresses[GAP - 1].clone()]);
    let low = rig.block(1_500, &both);
    // Only the element count is left of its filter, so no query can decode it.
    let cut = rig.keep(1_600, block_paying(1_600, &[]).0, &[vec![1]]);
    rig.filters.last_mut().unwrap().0.content.truncate(1);
    // In both windows when they overlap. Its filter holds every script `reveal` derives and is
    // cut after the first few values, so it matches `a` and cannot be decoded for `b`. Before
    // `reveal`, it cannot be decoded for `a` either.
    let derived = a_addresses[GAP..2 * GAP].iter().map(|to| to.script_pubkey().into_bytes());
    let mid = rig.keep(4_500, block_paying(4_500, &both[..1]).0, &derived.collect::<Vec<_>>());
    rig.filters.last_mut().unwrap().0.content.truncate(9);
    let high = rig.block(tip - 2_000, &both[1..]);
    // The last batch waits to be scanned for the scripts `reveal` derives, so its report does
    // not complete the scan.
    rig.block(tip - 100, &a_addresses[GAP + 6..][..1]);
    let below = rig.block(tip - 8_050, &a_addresses[3 * GAP + 5..]);
    let ahead = rig.block(tip + 50, &a_addresses[2 * GAP + 5..][..1]);
    let scanned = rig.start(0..tip).await;
    assert!(needed(&scanned).keys().eq([&cut, &mid]));
    // `b` is added to the running client at a saved height, and the next tick tracks it.
    add_second_wallet(&mut *rig.wallet.write().await);
    rig.wallet.write().await.update_wallet_synced_height(&b, 4_999);
    let events = rig.tick().await;
    assert!(needed(&events).keys().eq([&reveal]));
    // Neither block pays a script `a` watches yet, so its first batch commits without a change.
    rig.apply(a, &cut).await;
    rig.apply(a, &mid).await;
    assert_eq!(rig.synced(a).await, 4_999);
    // No tick until `b` grows too, so both grow before the same lookback.
    rig.apply(a, &reveal).await;
    assert_eq!((rig.synced(a).await, rig.synced(b).await), (tip - 501, tip - 501));
    rig.receive(tip + 1, &b_addresses[GAP - 1]).await;

    let events = rig.tick().await;
    let mid_wallets = if overlapping {
        BTreeSet::from([a, b])
    } else {
        BTreeSet::from([a])
    };
    let expected = [(low, [a].into()), (cut, [a].into()), (mid, mid_wallets), (high, [b].into())];
    assert_eq!(needed(&events), BTreeMap::from(expected));
    rig.drive(events).await;
    assert_eq!((rig.confirmed(a).await, rig.confirmed(b).await), (4 * DENOMINATION, DENOMINATION));
    assert_eq!((rig.synced(a).await, rig.synced(b).await), (tip - 1, tip - 1));
    // A block above `a`'s height anchors the lookback at its own height, not at `a`'s.
    rig.apply(a, &ahead).await;
    assert!(!rig.drive(vec![]).await.contains_key(&below));
}

/// A late block that changes the wallet is followed by a rescan from it, so a coin spent since
/// stays spent. X at 40 pays the indices `paid`, Y at 60 spends its first output, and Z at 30
/// pays the index a payment to `GAP + 5` reveals. The wallet was restored at the tip.
#[test_case(&[0, GAP + 5], false, 100, 4, 3 ; "block shared with a spent coin")]
#[test_case(&[GAP + 2], true, 100, 2, 1 ; "the client stops once the block is applied")]
#[test_case(&[3], false, 41, 1, 2 ; "the tip block pays an address watched all along")]
#[test_case(&[2 * GAP + 9], false, 100, 0, 1 ; "false match")]
#[tokio::test]
async fn a_late_block_is_corrected_by_the_rescan_from_it(
    paid: &[usize],
    crash: bool,
    tip: u32,
    confirmed: u64,
    applied: usize,
) {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(3 * GAP).await;
    let paid: Vec<_> = paid.iter().map(|index| addresses[*index].clone()).collect();
    let (x, _, _) = block_paying(40, &paid);
    let mut spend = block_paying(60, &addresses[1..3]).0.txdata.remove(0);
    spend.input[0].previous_output = OutPoint::new(x.txdata[0].txid(), 0);
    // A real filter holds the scripts its block spends, and can match a script by chance.
    let script = |address: &Address| address.script_pubkey().into_bytes();
    let x = rig.keep(40, x, &[script(&addresses[GAP + 5])]);
    rig.keep(60, Block::dummy(60, vec![spend]), &[script(&paid[0])]);
    rig.block(30, &[addresses[2 * GAP + 3].clone()]);
    rig.wallet.write().await.update_wallet_synced_height(&a, tip - 1);
    let events = rig.start(0..tip).await;
    rig.drive(events).await;

    rig.receive(44, &addresses[GAP - 1]).await;
    let mut events = rig.tick().await;
    assert!(needed(&events).contains_key(&x));
    assert_eq!(rig.manager.state(), SyncState::Syncing);
    if crash {
        rig.process(a, &x).await;
        events = rig.restart().await;
    }
    let passes = rig.drive(events).await;

    assert_eq!(passes.get(&x), Some(&applied));
    assert_eq!(rig.confirmed(a).await, confirmed * DENOMINATION);
    assert_eq!(rig.synced(a).await, tip - 1);
}

/// A lookback that finds a block for another new script requests it again, whether its last
/// pass is still queued or was applied without effect. `spender` spends coins of the indices
/// `GAP + 5` and `2 * GAP` that the wallet never saw, and pays index `2 * GAP + 3`.
#[tokio::test]
async fn a_second_lookback_requests_an_unchanged_block_again() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(3 * GAP).await;
    let (spender, _, _) = block_paying(40, &[addresses[2 * GAP + 3].clone()]);
    let spent = [GAP + 5, 2 * GAP].map(|index| addresses[index].script_pubkey().into_bytes());
    let spender = rig.keep(40, spender, &spent);
    // The second batch waits for this block, so no commit drops the record of a pass.
    let waiting = rig.block(7_000, &[addresses[2].clone()]);
    rig.start(0..10_000).await;
    let held = rig.tick().await;
    assert!(needed(&held).keys().eq([&waiting]));

    rig.receive(300, &addresses[GAP - 1]).await;
    assert!(needed(&rig.tick().await).keys().eq([&spender]));
    // The pass is still queued when the next lookback finds the block for index `2 * GAP`.
    let pass = rig.process(a, &spender).await;
    rig.receive(301, &addresses[GAP + 1]).await;
    assert!(needed(&rig.tick().await).keys().eq([&spender]));
    rig.handle(&pass).await;
    assert_eq!(rig.synced(a).await, 4_999, "no change, no rewind");

    rig.receive(302, &addresses[GAP + 10]).await;
    let mut events = rig.tick().await;
    assert!(needed(&events).keys().eq([&spender]));
    events.extend(held);
    rig.drive(events).await;
    assert_eq!(rig.confirmed(a).await, 2 * DENOMINATION, "`spender` and `waiting`");
}

/// A batch that matches a block a lookback has in flight waits for it. Block 5090 pays a
/// script wallet A watches late and a script of wallet B, which catches up below it. B's
/// checkpoint does not pass the block before it is applied.
#[tokio::test]
async fn a_batch_waits_for_a_block_a_lookback_has_in_flight() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let mut probe = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
    let b = add_second_wallet(&mut probe);
    let addresses = rig.addresses(2 * GAP).await;
    let b_addresses = external_addresses(&probe, &b, BIP44, 2 * GAP as u32);
    let shared = rig.block(5_090, &[b_addresses[0].clone(), addresses[GAP + 5].clone()]);
    // Matches a script B watches late by chance. A payment would rewind B and start a rescan.
    let chance = [b_addresses[GAP + 5].script_pubkey().into_bytes()];
    let old = rig.keep(40, Block::dummy(40, vec![]), &chance);
    let events = rig.start(0..5_200).await;
    rig.drive(events).await;

    // The tick that starts B's rescan tracks B, so a script B watches right after is looked back.
    add_second_wallet(&mut *rig.wallet.write().await);
    rig.wallet.write().await.update_wallet_synced_height(&b, 50);
    let mut events = rig.tick().await;
    assert_eq!(rig.manager.progress.committed_height(), 50, "the rescan for B");
    rig.receive(6_000, &addresses[GAP - 1]).await;
    rig.receive(6_001, &b_addresses[GAP - 1]).await;
    for _ in 0..4 {
        events.extend(rig.tick().await);
    }
    // A's lookback does not wait for B's rescan, and A's pass leaves the batch waiting for B's.
    let expected = [(old, BTreeSet::from([b])), (shared.clone(), BTreeSet::from([a, b]))];
    assert_eq!(needed(&events), BTreeMap::from(expected));
    events.extend(rig.apply(a, &shared).await);
    assert!(rig.synced(b).await < 5_090);
    rig.drive(events).await;
    assert_eq!((rig.confirmed(a).await, rig.confirmed(b).await), (DENOMINATION, DENOMINATION));
    assert_eq!((rig.synced(a).await, rig.synced(b).await), (5_199, 5_199));
}

/// A lookback that cannot read its filters keeps the new scripts and matches them later:
/// while the filters a rescan dropped are not stored again, and when loading them fails.
#[tokio::test]
async fn a_lookback_that_cannot_read_its_filters_is_retried() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(4 * GAP).await;
    rig.block(90, &[addresses[GAP + 5].clone()]);
    rig.block(80, &[addresses[2 * GAP + 3].clone()]);
    rig.block(70, &[addresses[3 * GAP - 1].clone()]);
    // The stored filters start at the wallet's saved height, as after a checkpoint sync.
    rig.wallet.write().await.update_wallet_synced_height(&a, 49);
    anchor_headers_at(&rig.manager.header_storage, 0, 50).await;
    let events = rig.start(50..100).await;
    rig.drive(events).await;
    assert_eq!(rig.synced(a).await, 99);

    add_second_wallet(&mut *rig.wallet.write().await);
    let mut events = rig.tick().await;
    assert_eq!(rig.manager.progress.stored_height(), 0, "the rescan dropped the stored filters");
    for (seed, index) in [(300, GAP - 1), (301, GAP + 10)] {
        rig.receive(seed, &addresses[index]).await;
        events.extend(rig.tick().await);
    }
    assert!(needed(&events).is_empty(), "no filters are stored to look back over");

    let events = rig.deliver(0..100).await;
    assert_eq!(needed(&events).len(), 2, "the last filter completes the scan, then the lookback");
    rig.manager.filter_storage.write().await.truncate_above(95).await.unwrap();
    rig.receive(302, &addresses[2 * GAP + 10]).await;
    assert!(rig.manager.tick(&rig.network).await.is_err());
    for height in 96..100 {
        rig.manager.filter_storage.write().await.store_filter(height, &[0; 32]).await.unwrap();
    }
    rig.drive(events).await;
    assert_eq!((rig.confirmed(a).await, rig.synced(a).await), (3 * DENOMINATION, 99));

    // A reconnect at the tip whose lookback fails reports the filters synced after the retry.
    let headers = Arc::clone(&rig.manager.header_storage);
    let dropped = headers.read().await.load_headers(96..100).await.unwrap();
    headers.write().await.truncate_above(95).await.unwrap();
    rig.receive(303, &addresses[3 * GAP + 1]).await;
    rig.manager.stop_sync();
    assert!(rig.manager.start_sync(&rig.network).await.is_err());
    headers.write().await.store_headers_at_height(&dropped, 96).await.unwrap();
    assert!(completes(&rig.tick().await));
}

/// A wallet saved ahead of the stored filters has the missing ones fetched before the filters
/// report synced, also when the filter headers reach its height in two steps. A script derived
/// meanwhile is matched once they are stored, without a new block.
#[tokio::test]
async fn filters_missing_below_a_synced_wallet_are_fetched_before_the_sync_completes() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(2 * GAP).await;
    let target = rig.block(50, &[addresses[GAP + 5].clone()]);
    store_chain(&rig.manager, 0..100, &rig.filters).await;
    rig.manager.filter_storage.write().await.truncate_above(89).await.unwrap();
    rig.wallet.write().await.update_wallet_synced_height(&a, 99);
    rig.reopen().await;
    for tip_height in [94, 99] {
        let stored = SyncEvent::FilterHeadersStored {
            start_height: 90,
            end_height: tip_height,
            tip_height,
        };
        assert!(rig.handle(&stored).await.is_empty());
    }
    rig.receive(300, &addresses[GAP - 1]).await;
    assert!(rig.tick().await.is_empty());

    assert!(!completes(&rig.deliver(90..99).await));
    let events = rig.deliver(99..100).await;
    assert!(needed(&events).keys().eq([&target]));
    assert!(!completes(&events));
    rig.drive(events).await;
    assert_eq!((rig.confirmed(a).await, rig.synced(a).await), (DENOMINATION, 99));
}

/// A lookback requests its blocks even when a later step of the same tick would fail. Here the
/// filters of the next batch cannot be read.
#[tokio::test]
async fn a_failing_batch_does_not_drop_the_blocks_of_a_lookback() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let addresses = rig.addresses(2 * GAP).await;
    let target = rig.block(50, &[addresses[GAP + 5].clone()]);
    rig.wallet.write().await.update_wallet_synced_height(&a, 99);
    assert!(needed(&rig.start(0..6_000).await).is_empty());
    rig.manager.filter_storage.write().await.truncate_above(5_995).await.unwrap();
    rig.receive(300, &addresses[GAP - 1]).await;

    let events = rig.tick().await;
    assert!(needed(&events).keys().eq([&target]));
    assert!(rig.manager.tick(&rig.network).await.is_err(), "the next batch cannot load");
    for height in 5_996..6_000 {
        rig.manager.filter_storage.write().await.store_filter(height, &[0; 32]).await.unwrap();
    }
    rig.drive(events).await;
    assert_eq!((rig.confirmed(a).await, rig.synced(a).await), (DENOMINATION, 5_999));
}

/// The provider owner keys pool of `wallet_id`.
fn owner_key_pool<'a>(
    manager: &'a mut WalletManager<ManagedWalletInfo>,
    wallet_id: &WalletId,
) -> &'a mut AddressPool {
    let info = manager.get_wallet_info_mut(wallet_id).expect("wallet info");
    let owner = info.accounts.provider_owner_keys.as_mut().expect("owner keys account");
    owner.managed_account_type_mut().address_pools_mut().remove(0)
}

/// A provider owner key derived after the filters below it were committed is matched
/// as the bare key hash a `ProRegTx` adds to its block's filter.
#[tokio::test]
async fn a_provider_key_derived_after_the_commit_is_looked_back() {
    let mut rig = Rig::new().await;
    let a = rig.a;
    let wallet = rig.wallet.read().await.get_wallet(&a).expect("wallet").clone();
    let key_source = wallet.key_source_for_account(AccountType::ProviderOwnerKeys);
    let derive = |pool: &mut AddressPool| {
        pool.generate_addresses(1, &key_source).expect("derive").remove(0).address
    };
    let derived = derive(&mut owner_key_pool(&mut *rig.wallet.write().await, &a).clone());
    let Payload::PubkeyHash(key_hash) = derived.payload() else {
        panic!("owner keys are P2PKH");
    };
    let key_hash = <[u8; 20]>::from(*key_hash).to_vec();
    let registration = rig.keep(40, block_paying(40, &[]).0, &[key_hash]);
    let events = rig.start(0..100).await;
    rig.drive(events).await;

    assert_eq!(derive(owner_key_pool(&mut *rig.wallet.write().await, &a)), derived);
    // A reconnect looks the new key back before it reports the filters synced.
    rig.manager.stop_sync();
    let events = rig.manager.start_sync(&rig.network).await.unwrap();
    assert!(needed(&events).contains_key(&registration));
    // A wallet removed while its lookback block is in flight does not hold the filters syncing.
    rig.wallet.write().await.remove_wallet(&a).expect("remove");
    rig.drive(events).await;
}

const SECOND_BIP44: AccountType = AccountType::Standard {
    index: ChildIndex::new_const(1),
    standard_account_type: StandardAccountType::BIP44Account,
};

/// Adds `account` to the wallet the way a host does at runtime.
fn add_account(
    manager: &mut WalletManager<ManagedWalletInfo>,
    wallet_id: &WalletId,
    account: AccountType,
) {
    let (wallet, info) = manager.get_wallet_mut_and_info_mut(wallet_id).expect("wallet present");
    wallet.add_account(account, None).expect("add account");
    info.add_managed_account(wallet, account).expect("add managed account");
}

/// A pass that ran before an account was added, but is handled after the rescan reset
/// the account causes, does not count for the rescan. The rescan applies the block again
/// and finds its payment to the account. The control handles the pass before the reset.
#[test_case(true ; "pass handled after the reset")]
#[test_case(false ; "pass handled before the reset")]
#[tokio::test]
async fn a_pass_queued_over_an_account_rescan_does_not_hide_its_block(queued: bool) {
    let (mut manager, wallet, wallet_id) = new_manager().await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let known = external_addresses(&*wallet.read().await, &wallet_id, BIP44, 1);
    let mut with_account = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
    let id = with_account
        .create_wallet_from_mnemonic(TEST_MNEMONIC, 0, WalletAccountCreationOptions::Default)
        .unwrap();
    add_account(&mut with_account, &id, SECOND_BIP44);
    let added = external_addresses(&with_account, &id, SECOND_BIP44, 1);
    // The block lies in the rescan's second batch, which is scanned only after the pass.
    let (block, filter, key) = block_paying(5_600, &[known[0].clone(), added[0].clone()]);
    let blocks = HashMap::from([(block.block_hash(), block.clone())]);

    store_chain(&manager, 0..6_000, &[(filter, key.clone())]).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: 0,
        end_height: 5_999,
        tip_height: 5_999,
    };
    let mut started = manager.handle_sync_event(&stored, &network).await.unwrap();
    started.extend(manager.tick(&network).await.unwrap());
    let requested = started.iter().any(
        |event| matches!(event, SyncEvent::BlocksNeeded { blocks } if blocks.contains_key(&key)),
    );
    assert!(requested, "the second batch requests the block");
    assert_eq!(manager.progress.committed_height(), 4_999);
    let event = process_block(&wallet, [wallet_id], &block, 5_600).await;

    add_account(&mut *wallet.write().await, &wallet_id, SECOND_BIP44);
    let mut events = vec![];
    if !queued {
        events.extend(manager.handle_sync_event(&event, &network).await.unwrap());
    }
    events.extend(manager.tick(&network).await.unwrap());
    assert_eq!(manager.progress.committed_height(), 0, "the rescan for the account");
    if queued {
        events.extend(manager.handle_sync_event(&event, &network).await.unwrap());
    }
    drive_to_quiescence(&mut manager, &wallet, &blocks, events).await;

    let guard = wallet.read().await;
    let confirmed = guard.get_wallet_balance(&wallet_id).expect("balance").confirmed();
    assert_eq!(confirmed, 2 * DENOMINATION, "both outputs, the account's too");
    assert_eq!(guard.wallet_synced_height(&wallet_id), 5_999);
}
