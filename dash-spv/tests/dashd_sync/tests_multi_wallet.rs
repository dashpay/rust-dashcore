use key_wallet::managed_account::managed_account_type::ManagedAccountType;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::ChildIndex;
use key_wallet_manager::WalletManager;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use test_case::test_case;
use tokio::sync::RwLock;

use dash_spv::chain::checkpoints::CHECKPOINT_HEADERS;
use dash_spv::client::chain::LegacyOpen;
use dash_spv::test_utils::{
    BlockHeaderStorage, DashCoreNode, DiskStorageManager, FilterHeaderStorage, StorageManager,
};
use dash_spv::types::HashedBlockHeader;
use dash_spv::{ClientConfig, Network, ProgressPercentage, SyncState};
use dashcore::block::Header;
use dashcore::consensus::deserialize;
use dashcore::{Address, Amount};

use super::helpers::{
    count_wallet_transactions, get_spendable_balance, wait_for_sync, wait_for_wallet_synced,
    EMPTY_MNEMONIC, SECONDARY_MNEMONIC,
};
use super::setup::{create_and_start_client, TestContext};
use dash_spv::test_utils::{
    create_test_wallet, default_test_account_options, DashdTestContext, TestChain, SYNC_TIMEOUT,
};
use key_wallet::account::ManagedAccountTrait;

/// Derive a fresh BIP44 external receive address for `mnemonic` without
/// touching the live wallet manager. Builds a temporary manager, pulls the
/// first unused address from account 0, and drops the temporary manager.
async fn reserve_first_address(mnemonic: &str) -> Address {
    let (temp_mgr, temp_id) = create_test_wallet(mnemonic, Network::Regtest);
    let reader = temp_mgr.read().await;
    let info = reader.get_wallet_info(&temp_id).expect("temp wallet info");
    let account = info
        .accounts()
        .standard_bip44_accounts
        .get(&ChildIndex::ZERO)
        .expect("temp wallet BIP44 account 0");
    let ManagedAccountType::Standard {
        external_addresses,
        ..
    } = &account.managed_account_type()
    else {
        panic!("temp wallet account 0 is not a Standard account type");
    };
    external_addresses
        .unused_addresses()
        .into_iter()
        .next()
        .expect("temp wallet receive address available")
}

/// Read a wallet's `(synced_height, last_processed_height)` snapshot.
async fn wallet_heights(
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallet_id: &key_wallet_manager::WalletId,
) -> (u32, u32) {
    let reader = wallet.read().await;
    let info = reader.get_wallet_info(wallet_id).expect("wallet info");
    (info.synced_height(), info.last_processed_height())
}

/// How long a wait may go without any watched height increasing.
const SYNC_STALL_WINDOW: Duration = Duration::from_secs(120);

/// Overall limit for a wait that is still advancing.
const SYNC_CEILING: Duration = Duration::from_secs(SYNC_TIMEOUT.as_secs() * 3);

/// Last observed heights and when any of them last increased.
struct StallClock<const N: usize> {
    heights: [u32; N],
    since: tokio::time::Instant,
    ceiling: tokio::time::Instant,
}

impl<const N: usize> StallClock<N> {
    fn new(heights: [u32; N]) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            heights,
            since: now,
            ceiling: now + SYNC_CEILING,
        }
    }

    /// Returns true once `SYNC_CEILING` has passed since the clock started.
    fn past_ceiling(&self) -> bool {
        tokio::time::Instant::now() > self.ceiling
    }

    /// Records `heights` and returns true once none has increased for `SYNC_STALL_WINDOW`.
    fn stalled(&mut self, heights: [u32; N]) -> bool {
        if heights.iter().zip(self.heights.iter()).any(|(now, last)| now > last) {
            self.since = tokio::time::Instant::now();
        }
        self.heights = heights;
        self.since.elapsed() > SYNC_STALL_WINDOW
    }
}

/// End-to-end coverage for the runtime wallet-add path.
///
/// 1. Start with an empty `WalletManager`, add the pre-funded test wallet
///    (W1) at runtime with `birth_height = 0`, and verify the rescan finds
///    every expected transaction.
/// 2. Mine a block funding W2's address, add W2 with `birth_height` before
///    the funding block, and verify it picks up its transaction during
///    catch-up without regressing W1's per-wallet heights.
/// 3. Add W3 with `birth_height` beyond tip, mine past it, fund W3 in the
///    next block, and verify W3 picks up the funding tx via the per-wallet
///    live-monitoring path.
#[tokio::test]
async fn test_wallet_added_at_runtime_catches_up() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let initial_height = ctx.dashd.initial_height;

    // Step 1: add the pre-funded test wallet (W1) at runtime.
    let w1_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                &ctx.dashd.wallet.mnemonic,
                0,
                default_test_account_options(),
            )
            .expect("add pre-funded W1 at runtime")
    };
    wait_for_wallet_synced(client_handle.client.wallet(), &w1_id, initial_height).await;
    ctx.assert_wallet_synced(
        &client_handle.client.progress().await,
        client_handle.client.wallet(),
        &w1_id,
    )
    .await;

    // Step 2: mine a block funding W2, then add W2 with birth before that block.
    let w2_address = reserve_first_address(EMPTY_MNEMONIC).await;
    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    let w2_txid = ctx.dashd.node.send_to_address(&w2_address, Amount::from_sat(100_000_000));
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let height_with_w2_tx = initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, height_with_w2_tx).await;

    // dashd mines coinbase to a separate "default" wallet that does not share
    // W1's mnemonic, but the W2 funding spend itself is sent from dashd's
    // primary wallet (which does share W1's mnemonic), so W1 picks up the
    // spend as a sending-side tx.
    let w1_tx_count_before_w2 =
        count_wallet_transactions(client_handle.client.wallet(), &w1_id).await;
    let (w1_synced_before_w2, w1_processed_before_w2) =
        wallet_heights(client_handle.client.wallet(), &w1_id).await;

    let w2_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                EMPTY_MNEMONIC,
                initial_height,
                default_test_account_options(),
            )
            .expect("add W2 at runtime")
    };

    wait_for_wallet_synced(client_handle.client.wallet(), &w2_id, height_with_w2_tx).await;
    let (w1_synced_after_w2, w1_processed_after_w2) =
        wallet_heights(client_handle.client.wallet(), &w1_id).await;
    assert!(
        w1_synced_after_w2 >= w1_synced_before_w2,
        "W1 synced_height regressed during W2 rescan: {} -> {}",
        w1_synced_before_w2,
        w1_synced_after_w2,
    );
    assert!(
        w1_processed_after_w2 >= w1_processed_before_w2,
        "W1 last_processed_height regressed during W2 rescan: {} -> {}",
        w1_processed_before_w2,
        w1_processed_after_w2,
    );

    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w2_id).await,
        1,
        "W2 should have picked up its one funding tx"
    );
    assert_eq!(
        get_spendable_balance(client_handle.client.wallet(), &w2_id).await,
        100_000_000,
        "W2 balance should match the funded amount"
    );
    let w2_has_tx = {
        let reader = client_handle.client.wallet().read().await;
        let info = reader.get_wallet_info(&w2_id).expect("W2 info");
        info.accounts()
            .all_accounts()
            .iter()
            .any(|account| account.transactions().contains_key(&w2_txid))
    };
    assert!(w2_has_tx, "W2 should have funding tx {} after rescan", w2_txid);
    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w1_id).await,
        w1_tx_count_before_w2,
        "W1 transaction count must not change across W2's rescan"
    );

    // Step 3: add W3 with birth beyond tip, advance the tip past birth, fund
    // W3 in the next block, and verify W3 picks up the tx via per-wallet live
    // monitoring (no runtime-add rescan needed since birth was in the future).
    let future_height = height_with_w2_tx + 10;
    let w3_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                SECONDARY_MNEMONIC,
                future_height,
                default_test_account_options(),
            )
            .expect("add W3 at runtime")
    };

    let w1_tx_count_before_w3 =
        count_wallet_transactions(client_handle.client.wallet(), &w1_id).await;
    let w2_tx_count_before_w3 =
        count_wallet_transactions(client_handle.client.wallet(), &w2_id).await;

    let w3_address = {
        let reader = client_handle.client.wallet().read().await;
        let info = reader.get_wallet_info(&w3_id).expect("W3 info");
        let account = info
            .accounts()
            .standard_bip44_accounts
            .get(&ChildIndex::ZERO)
            .expect("W3 BIP44 account 0");
        let ManagedAccountType::Standard {
            external_addresses,
            ..
        } = &account.managed_account_type()
        else {
            panic!("W3 account 0 is not a Standard account type");
        };
        external_addresses
            .unused_addresses()
            .into_iter()
            .next()
            .expect("W3 should have an unused receive address")
    };

    ctx.dashd.node.generate_blocks(10, &miner_address);
    let w3_funding_txid = ctx.dashd.node.send_to_address(&w3_address, Amount::from_sat(40_000_000));
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let w3_funding_height = future_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, w3_funding_height).await;
    wait_for_wallet_synced(client_handle.client.wallet(), &w3_id, w3_funding_height).await;

    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w3_id).await,
        1,
        "W3 should have exactly its one funding tx",
    );
    assert_eq!(
        get_spendable_balance(client_handle.client.wallet(), &w3_id).await,
        40_000_000,
        "W3 balance should match the funded amount",
    );
    let w3_has_funding_tx = {
        let reader = client_handle.client.wallet().read().await;
        let info = reader.get_wallet_info(&w3_id).expect("W3 info");
        info.accounts()
            .all_accounts()
            .iter()
            .any(|account| account.transactions().contains_key(&w3_funding_txid))
    };
    assert!(w3_has_funding_tx, "W3 should hold funding tx {}", w3_funding_txid);
    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w2_id).await,
        w2_tx_count_before_w3,
        "W2 transaction count must not change after W3's birth-and-fund cycle",
    );

    // The 11 new blocks contribute no coinbase txs to W1 (dashd mines coinbase
    // to the separate "default" wallet), so the only new W1 entry is the
    // outgoing W3-funding spend from dashd's primary wallet.
    let w1_tx_count_after_w3 =
        count_wallet_transactions(client_handle.client.wallet(), &w1_id).await;
    assert_eq!(
        w1_tx_count_after_w3,
        w1_tx_count_before_w3 + 1,
        "W1 should have picked up exactly the W3-funding spend",
    );

    client_handle.shutdown().await;
}

/// A single block carries funding transactions for two distinct wallets that
/// are both added at runtime after the initial sync. The runtime-add rescan
/// must scan the shared block once, attribute it to both wallets, and deliver
/// the block to each wallet's processor with only its own transaction visible.
#[tokio::test]
async fn test_runtime_add_shared_block_two_wallets() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let initial_height = ctx.dashd.initial_height;

    let w1_address = reserve_first_address(EMPTY_MNEMONIC).await;
    let w2_address = reserve_first_address(SECONDARY_MNEMONIC).await;

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    let w1_txid = ctx.dashd.node.send_to_address(&w1_address, Amount::from_sat(50_000_000));
    let w2_txid = ctx.dashd.node.send_to_address(&w2_address, Amount::from_sat(70_000_000));
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let shared_block_height = initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, shared_block_height).await;

    let w1_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                EMPTY_MNEMONIC,
                initial_height,
                default_test_account_options(),
            )
            .expect("add W1 at runtime")
    };
    let w2_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                SECONDARY_MNEMONIC,
                initial_height,
                default_test_account_options(),
            )
            .expect("add W2 at runtime")
    };

    wait_for_wallet_synced(client_handle.client.wallet(), &w1_id, shared_block_height).await;
    wait_for_wallet_synced(client_handle.client.wallet(), &w2_id, shared_block_height).await;

    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w1_id).await,
        1,
        "W1 should have its single funding tx after the shared-block rescan"
    );
    assert_eq!(
        count_wallet_transactions(client_handle.client.wallet(), &w2_id).await,
        1,
        "W2 should have its single funding tx after the shared-block rescan"
    );
    assert_eq!(
        get_spendable_balance(client_handle.client.wallet(), &w1_id).await,
        50_000_000,
        "W1 balance should match its funded amount"
    );
    assert_eq!(
        get_spendable_balance(client_handle.client.wallet(), &w2_id).await,
        70_000_000,
        "W2 balance should match its funded amount"
    );

    let (w1_has_own, w1_has_other, w2_has_own, w2_has_other) = {
        let reader = client_handle.client.wallet().read().await;
        let w1_info = reader.get_wallet_info(&w1_id).expect("W1 info");
        let w2_info = reader.get_wallet_info(&w2_id).expect("W2 info");
        let w1_txids: HashSet<_> = w1_info
            .accounts()
            .all_accounts()
            .iter()
            .flat_map(|a| a.transactions().keys().copied())
            .collect();
        let w2_txids: HashSet<_> = w2_info
            .accounts()
            .all_accounts()
            .iter()
            .flat_map(|a| a.transactions().keys().copied())
            .collect();
        (
            w1_txids.contains(&w1_txid),
            w1_txids.contains(&w2_txid),
            w2_txids.contains(&w2_txid),
            w2_txids.contains(&w1_txid),
        )
    };
    assert!(w1_has_own, "W1 must have its own funding tx {}", w1_txid);
    assert!(!w1_has_other, "W1 must not have W2's tx {}", w2_txid);
    assert!(w2_has_own, "W2 must have its own funding tx {}", w2_txid);
    assert!(!w2_has_other, "W2 must not have W1's tx {}", w1_txid);

    client_handle.shutdown().await;
}

/// Add a second wallet while the FiltersManager is still mid-flight on the
/// initial filter download. W1 (the pre-funded test wallet) starts the client
/// from genesis with `birth_height = 0`; once `committed_height` crosses the
/// midpoint of the chain but before reaching tip, W2 (the empty mnemonic) is
/// added with `birth_height = 0`. The rescan trigger fires against a
/// `Syncing`-state FiltersManager, dragging `committed_height` back to 0,
/// clearing in-flight batches, and re-issuing them. Throughout the re-issue,
/// W1's per-wallet `synced_height` and `last_processed_height` must never
/// regress, and the final state must match the dashd reference.
/// `TestChain::Full` is required so the filter download is long enough to
/// observe a stable mid-flight state.
#[tokio::test]
async fn test_runtime_add_during_initial_sync() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };

    let initial_height = ctx.dashd.initial_height;

    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let w1_id = {
        let mut wallet_guard = wallet.write().await;
        wallet_guard
            .create_wallet_from_mnemonic(
                &ctx.dashd.wallet.mnemonic,
                0,
                default_test_account_options(),
            )
            .expect("add W1 before start")
    };

    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;

    let midpoint = initial_height / 2;
    let mut filter_stall = StallClock::new([0]);
    loop {
        let (filter_height, header_height) = {
            let progress = client_handle.progress_receiver.borrow_and_update();
            (
                progress.filters().ok().map(|f| f.committed_height()).unwrap_or(0),
                progress.headers().ok().map(|h| h.current_height()).unwrap_or(0),
            )
        };
        if filter_height >= midpoint && filter_height < initial_height {
            tracing::info!(
                "Mid-flight: filter committed_height={} (midpoint={}, tip={})",
                filter_height,
                midpoint,
                initial_height,
            );
            break;
        }
        if filter_height >= initial_height {
            panic!(
                "filter sync reached tip ({}) before W2 could be added; \
                 lower the midpoint threshold or use a larger TestChain",
                initial_height,
            );
        }
        if filter_stall.stalled([filter_height]) {
            panic!(
                "filter committed_height stopped at {} for {:?} before reaching midpoint {} \
                 (header height {})",
                filter_height, SYNC_STALL_WINDOW, midpoint, header_height,
            );
        }
        if filter_stall.past_ceiling() {
            panic!(
                "filter committed_height did not reach midpoint {} within {:?}, \
                 still advancing at {} (header height {})",
                midpoint, SYNC_CEILING, filter_height, header_height,
            );
        }
        tokio::select! {
            _ = client_handle.progress_receiver.changed() => {}
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    let (w1_synced_at_add, w1_processed_at_add) = wallet_heights(&wallet, &w1_id).await;
    assert!(
        w1_synced_at_add < initial_height,
        "W1 must be in mid-flight at the moment W2 is added (synced_height={}, tip={})",
        w1_synced_at_add,
        initial_height,
    );

    let w2_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(EMPTY_MNEMONIC, 0, default_test_account_options())
            .expect("add W2 mid-flight")
    };

    let mut wallets_stall = StallClock::new([w1_synced_at_add, 0]);
    loop {
        let (w1_synced_now, w1_processed_now) = wallet_heights(&wallet, &w1_id).await;
        let (w2_synced_now, _) = wallet_heights(&wallet, &w2_id).await;
        assert!(
            w1_synced_now >= w1_synced_at_add,
            "W1 synced_height regressed during mid-flight rescan: {} -> {}",
            w1_synced_at_add,
            w1_synced_now,
        );
        assert!(
            w1_processed_now >= w1_processed_at_add,
            "W1 last_processed_height regressed during mid-flight rescan: {} -> {}",
            w1_processed_at_add,
            w1_processed_now,
        );
        if w1_synced_now >= initial_height && w2_synced_now >= initial_height {
            break;
        }
        if wallets_stall.stalled([w1_synced_now, w2_synced_now]) {
            panic!(
                "wallets stopped advancing for {:?}: W1.synced={}, W2.synced={}, tip={}",
                SYNC_STALL_WINDOW, w1_synced_now, w2_synced_now, initial_height,
            );
        }
        if wallets_stall.past_ceiling() {
            panic!(
                "wallets did not reach tip within {:?}, still advancing: W1.synced={}, \
                 W2.synced={}, tip={}",
                SYNC_CEILING, w1_synced_now, w2_synced_now, initial_height,
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    ctx.assert_wallet_synced(&client_handle.client.progress().await, &wallet, &w1_id).await;
    assert_eq!(
        count_wallet_transactions(&wallet, &w2_id).await,
        0,
        "W2 should have 0 transactions after rescan",
    );
    assert_eq!(
        get_spendable_balance(&wallet, &w2_id).await,
        0,
        "W2 should have 0 balance after rescan",
    );

    client_handle.shutdown().await;
}

/// Compose a runtime-add rescan with a live tip advance. W1 (the pre-funded
/// test wallet) syncs to tip via the initial sync path. W2 (the empty
/// mnemonic) is then added at runtime with `birth_height = 0`, dragging
/// `committed_height` back to genesis. While the rescan is climbing back
/// through the chain, the test funds W2's address and mines additional
/// blocks via dashd RPC so `extend_target` raises `target_height` while the
/// lowered `committed_height` is still in flight. Both wallets must reach
/// the new tip with W1's per-wallet heights never regressing, and W2 must
/// hold its single funding transaction. `TestChain::Full` is required so
/// the rescan spans many filter batches and the mid-flight window is large
/// enough to interleave RPC mining.
#[tokio::test]
async fn test_runtime_add_with_tip_advance_during_rescan() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let initial_height = ctx.dashd.initial_height;

    let mut client_handle = ctx.spawn_new_client().await;
    wait_for_sync(&mut client_handle.progress_receiver, initial_height).await;
    let w1_id = ctx.wallet_id;
    ctx.assert_wallet_synced(&client_handle.client.progress().await, &ctx.wallet, &w1_id).await;

    let w1_tx_count_before = count_wallet_transactions(&ctx.wallet, &w1_id).await;
    let (w1_synced_before, w1_processed_before) = wallet_heights(&ctx.wallet, &w1_id).await;

    let w2_address = reserve_first_address(EMPTY_MNEMONIC).await;

    let w2_id = {
        let mut wallet_guard = client_handle.client.wallet().write().await;
        wallet_guard
            .create_wallet_from_mnemonic(EMPTY_MNEMONIC, 0, default_test_account_options())
            .expect("add W2 at runtime")
    };

    // Wait for the rescan trigger to lower committed_height. Batches complete
    // in parallel, so committed_height can jump straight from below the
    // midpoint to tip and waiting for the midpoint races the rescan.
    let trigger_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let filter_height = {
            let progress = client_handle.progress_receiver.borrow_and_update();
            progress.filters().ok().map(|f| f.committed_height()).unwrap_or(0)
        };
        if filter_height < initial_height {
            tracing::info!(
                "Rescan trigger fired: committed_height dropped to {} (was {})",
                filter_height,
                initial_height,
            );
            break;
        }
        if tokio::time::Instant::now() > trigger_deadline {
            panic!(
                "rescan trigger did not fire within 30s, committed_height still at {}",
                filter_height,
            );
        }
        tokio::select! {
            _ = client_handle.progress_receiver.changed() => {}
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    let w2_funding_txid = ctx.dashd.node.send_to_address(&w2_address, Amount::from_sat(60_000_000));
    ctx.dashd.node.generate_blocks(5, &miner_address);
    let new_tip = initial_height + 5;

    let final_deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        let (w1_synced_now, w1_processed_now) = wallet_heights(&ctx.wallet, &w1_id).await;
        let (w2_synced_now, _) = wallet_heights(&ctx.wallet, &w2_id).await;
        assert!(
            w1_synced_now >= w1_synced_before,
            "W1 synced_height regressed: {} -> {}",
            w1_synced_before,
            w1_synced_now,
        );
        assert!(
            w1_processed_now >= w1_processed_before,
            "W1 last_processed_height regressed: {} -> {}",
            w1_processed_before,
            w1_processed_now,
        );
        if w1_synced_now >= new_tip && w2_synced_now >= new_tip {
            break;
        }
        if tokio::time::Instant::now() > final_deadline {
            panic!(
                "wallets did not reach new tip {} within 180s: W1.synced={}, W2.synced={}",
                new_tip, w1_synced_now, w2_synced_now,
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The 5 new blocks contribute no coinbase txs to W1 (dashd mines coinbase
    // to the separate "default" wallet), so the only new W1 entry is the
    // outgoing W2-funding spend from dashd's primary wallet.
    let w1_tx_count_after = count_wallet_transactions(&ctx.wallet, &w1_id).await;
    assert_eq!(
        w1_tx_count_after,
        w1_tx_count_before + 1,
        "W1 should have picked up exactly the W2-funding spend",
    );

    assert_eq!(
        count_wallet_transactions(&ctx.wallet, &w2_id).await,
        1,
        "W2 should have exactly its one funding tx",
    );
    assert_eq!(
        get_spendable_balance(&ctx.wallet, &w2_id).await,
        60_000_000,
        "W2 balance should match the funded amount",
    );
    let w2_has_funding = {
        let reader = ctx.wallet.read().await;
        let info = reader.get_wallet_info(&w2_id).expect("W2 info");
        info.accounts()
            .all_accounts()
            .iter()
            .any(|account| account.transactions().contains_key(&w2_funding_txid))
    };
    assert!(w2_has_funding, "W2 should hold funding tx {}", w2_funding_txid);

    client_handle.shutdown().await;
}

/// `ensure_wallet` accepts a wallet that is already loaded and creates only one dashd reports
/// missing. It used to create on any load error, so a `loadwallet` the RPC transport re-sent
/// after a timeout ("already loaded") made it try to create the existing wallet (BL-287).
#[tokio::test]
async fn test_ensure_wallet_already_loaded_and_missing() {
    out_under_rdashd!();
    let Some(ctx) = DashdTestContext::new(TestChain::Minimal).await else {
        return;
    };
    // The context loaded "default" already.
    ctx.node.ensure_wallet("default");
    ctx.node.ensure_wallet("created");
    ctx.node.ensure_wallet("created");
    ctx.node.get_new_address_from_wallet("created");
}

/// Stores the headers a checkpoint at `height` of `node`'s chain holds, so the
/// client anchors there as on a bundled one.
async fn anchor_at_checkpoint(config: &ClientConfig, node: &DashCoreNode, height: u32) {
    let start = height + 1 - CHECKPOINT_HEADERS as u32;
    let headers: Vec<HashedBlockHeader> = (start..=height)
        .map(|h| {
            let hash = node.get_block_hash(h).to_string();
            let hex = node.try_rpc_call("getblockheader", &[hash.into(), false.into()]).unwrap();
            let bytes = hex_conservative::decode_to_vec(hex.as_str().unwrap()).unwrap();
            deserialize::<Header>(&bytes).unwrap().into()
        })
        .collect();
    let mut storage = DiskStorageManager::new(config).await.unwrap();
    storage.store_headers_at_height(&headers, start).await.unwrap();
    storage.stop().await;
}

/// A wallet born at genesis, added after the client anchored on a checkpoint
/// above it synced one born at the tip, gets its full history, optionally
/// across a restart and a block mined meanwhile.
#[test_case(false, false ; "at runtime")]
#[test_case(false, true ; "at runtime mining")]
#[test_case(true, false ; "across restart")]
#[test_case(true, true ; "across restart mining")]
#[tokio::test]
async fn test_wallet_added_below_synced_wallet(restart: bool, mine: bool) {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    if mine && !ctx.dashd.supports_mining {
        return;
    }
    let height = ctx.dashd.initial_height;
    anchor_at_checkpoint(&ctx.client_config, &ctx.dashd.node, height / 2).await;
    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let tip_id = wallet
        .write()
        .await
        .create_wallet_from_mnemonic(EMPTY_MNEMONIC, height, default_test_account_options())
        .unwrap();
    let mut handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut handle.progress_receiver, height).await;

    if restart {
        handle.stop().await;
    }
    let history_id = wallet
        .write()
        .await
        .create_wallet_from_mnemonic(&ctx.dashd.wallet.mnemonic, 0, default_test_account_options())
        .unwrap();
    if restart {
        handle.shutdown().await;
        handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    }

    let tip = height + mine as u32;
    if mine {
        let miner = ctx.dashd.node.get_new_address_from_wallet("default");
        ctx.dashd.node.generate_blocks(1, &miner);
    }

    wait_for_sync(&mut handle.progress_receiver, tip).await;
    wait_for_wallet_synced(&wallet, &history_id, tip).await;
    wait_for_wallet_synced(&wallet, &tip_id, tip).await;

    let progress = handle.client.progress().await;
    for (part, state) in [
        (
            progress.headers().unwrap() as &dyn ProgressPercentage,
            progress.headers().unwrap().state(),
        ),
        (progress.filter_headers().unwrap(), progress.filter_headers().unwrap().state()),
    ] {
        assert_eq!(state, SyncState::Synced);
        assert_eq!(part.missing_below(), 0);
        assert_eq!(part.percentage(), 1.0);
    }
    ctx.assert_wallet_synced_at(&progress, &wallet, &history_id, tip).await;
    assert_eq!(count_wallet_transactions(&wallet, &tip_id).await, 0);
    handle.shutdown().await;
}

/// A wallet born at the checkpoint the client anchored on, rewound below its birth
/// height as a full rescan does, is scanned again up to the tip.
#[tokio::test]
async fn test_rescan_below_birth_of_a_wallet_born_at_the_anchor() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    let height = ctx.dashd.initial_height;
    let anchor = height / 2;
    anchor_at_checkpoint(&ctx.client_config, &ctx.dashd.node, anchor).await;
    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let wallet_id = wallet
        .write()
        .await
        .create_wallet_from_mnemonic(EMPTY_MNEMONIC, anchor, default_test_account_options())
        .unwrap();
    let mut handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut handle.progress_receiver, height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, height).await;

    wallet.write().await.get_wallet_info_mut(&wallet_id).unwrap().update_synced_height(0);
    wait_for_wallet_synced(&wallet, &wallet_id, height).await;
    wait_for_sync(&mut handle.progress_receiver, height).await;
    handle.stop().await;
}

/// DEC-2241: a store the legacy writer seeded with a checkpoint's window, and no chain row, is
/// reset once at the first open, with its typed event, to the anchor `start_from_height` selects:
/// the highest built-in checkpoint at or below it, which on regtest is genesis. The client then
/// syncs the whole chain, and the wallet with it.
#[tokio::test]
async fn test_legacy_seeded_store_resets_to_the_start_height_anchor() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    let height = ctx.dashd.initial_height;
    let anchor = height / 2;
    anchor_at_checkpoint(&ctx.client_config, &ctx.dashd.node, anchor).await;
    let mut config = ctx.client_config.clone();
    config.start_from_height = Some(anchor);

    let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
    let wallet_id = wallet
        .write()
        .await
        .create_wallet_from_mnemonic(&ctx.dashd.wallet.mnemonic, 0, default_test_account_options())
        .unwrap();
    let mut handle = create_and_start_client(&config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut handle.progress_receiver, height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, height).await;
    let opens = handle.client.legacy_opens();
    let seeded = anchor + 1 - CHECKPOINT_HEADERS as u32;
    assert!(
        matches!(opens[..], [LegacyOpen::Reset { from, to, .. }] if from.0 == seeded && to.0 == 0),
        "{opens:?}"
    );
    handle.shutdown().await;

    let mut storage = DiskStorageManager::new(&config).await.unwrap();
    let start = storage.get_start_height().await;
    storage.stop().await;
    assert_eq!(start, Some(0), "the seeded window was reset, not kept");
}

/// A wallet below a checkpoint gets its full history, including after reopening storage.
#[tokio::test]
async fn test_wallet_born_below_the_anchor_gets_its_history() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    let height = ctx.dashd.initial_height;
    anchor_at_checkpoint(&ctx.client_config, &ctx.dashd.node, height / 2).await;
    let expected: HashSet<String> = ctx
        .dashd
        .wallet
        .transactions
        .iter()
        .map(|tx| tx["txid"].as_str().unwrap().to_string())
        .collect();
    assert!(!expected.is_empty());
    for _ in 0..2 {
        let wallet =
            Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(Network::Regtest)));
        let wallet_id = wallet
            .write()
            .await
            .create_wallet_from_mnemonic(
                &ctx.dashd.wallet.mnemonic,
                0,
                default_test_account_options(),
            )
            .unwrap();
        let mut handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
        wait_for_sync(&mut handle.progress_receiver, height).await;
        wait_for_wallet_synced(&wallet, &wallet_id, height).await;
        let progress = handle.client.progress().await;
        for (part, state) in [
            (
                progress.headers().unwrap() as &dyn ProgressPercentage,
                progress.headers().unwrap().state(),
            ),
            (progress.filter_headers().unwrap(), progress.filter_headers().unwrap().state()),
        ] {
            assert_eq!(state, SyncState::Synced);
            assert_eq!(part.missing_below(), 0);
            assert_eq!(part.percentage(), 1.0);
        }
        let scanned: HashSet<String> = {
            let reader = wallet.read().await;
            let info = reader.get_wallet_info(&wallet_id).unwrap();
            info.accounts()
                .all_accounts()
                .iter()
                .flat_map(|account| account.transactions().keys().copied())
                .chain(info.immature_transactions().iter().map(|tx| tx.txid()))
                .map(|txid| txid.to_string())
                .collect()
        };
        assert_eq!(scanned, expected);
        handle.shutdown().await;
        let mut storage = DiskStorageManager::new(&ctx.client_config).await.unwrap();
        assert_eq!(storage.get_start_height().await, Some(0));
        assert_eq!(storage.filter_headers().read().await.get_filter_start_height().await, Some(0));
        storage.stop().await;
    }
}
