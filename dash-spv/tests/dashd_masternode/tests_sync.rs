//! Masternode list sync tests using dashd.
//!
//! These tests verify SPV masternode list synchronization against a pre-generated
//! regtest masternode network (1 controller + 4 masternodes with DKG cycles).

use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use dash_spv::{MasternodeListNotCurrentError, ProgressPercentage, SpvError, SyncEvent, SyncState};
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::{LLMQType, QUORUM_MEMBER_LIST_OFFSET};
use dashcore::{Amount, QuorumHash};
use futures::poll;
use tokio::sync::Mutex;
use tokio::{task, time};

use super::helpers::{
    assert_all_rotated_quorums_verified, assert_storage_did_not_shrink, assert_storage_persisted,
    storage_snapshot, wait_for_chainlock_height_at_least, wait_for_instant_lock_received,
    wait_for_masternode_sync, wait_for_mn_state_event, wait_for_mn_state_event_above,
    wait_for_mn_state_with_stored_cycle_above,
};
use super::setup::{
    create_and_start_client, create_client, create_dummy_wallet, create_mn_test_config,
    create_wallet_from_controller, receive_address, wait_for_controller_islock, TestContext,
    SYNC_TIMEOUT,
};

/// Sync masternode list against a pre-generated regtest controller node.
///
/// Verifies that the SPV client can complete masternode list sync (QRInfo + MnListDiff)
/// and that the MasternodeStateUpdated event fires.
#[tokio::test]
async fn test_masternode_list_sync() {
    let Some(ctx) = TestContext::new(true).await else {
        return;
    };

    let expected_masternodes = ctx.mn_ctx.metadata.masternodes.len();
    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);

    let mut client_handle = create_client(&config, Arc::clone(&wallet)).await;
    assert_eq!(client_handle.client.latest_coinbase().await, None);
    client_handle.run().await;

    // Wait for the MasternodeStateUpdated event
    let mn_height =
        wait_for_mn_state_event(&mut client_handle.sync_event_receiver, SYNC_TIMEOUT).await;
    assert!(mn_height > 0, "Masternode state height should be positive");

    // Wait for full masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;

    assert_eq!(mn_progress.state(), SyncState::Synced, "Masternode sync should reach Synced state");
    assert!(mn_progress.current_height() > 0, "Masternode sync height should be positive");
    tracing::info!(
        "Masternode sync verified: state={:?}, height={}, diffs={}",
        mn_progress.state(),
        mn_progress.current_height(),
        mn_progress.diffs_processed()
    );

    // The engine must hold a masternode list whose entry count matches the
    // pre-generated network metadata. A successful sync that ends with an
    // empty engine indicates the MnListDiff/QRInfo plumbing dropped data.
    {
        let engine = client_handle.engine.read().await;
        let latest_list = engine.latest_masternode_list().expect("Should have a masternode list");
        assert!(
            !latest_list.masternodes.is_empty(),
            "Engine should have at least one masternode after sync"
        );
        assert_eq!(
            latest_list.masternodes.len(),
            expected_masternodes,
            "Engine masternode count {} should match pre-generated metadata count {}",
            latest_list.masternodes.len(),
            expected_masternodes,
        );
    }

    // The client accessors return the engine's newest list, from both async
    // and blocking callers.
    {
        let engine_list = client_handle.engine.read().await.latest_masternode_list().cloned();
        assert!(engine_list.is_some());
        assert_eq!(client_handle.client.latest_masternode_list().await, engine_list);
        assert_eq!(client_handle.client.check_masternode_list().await, Ok(()));
        assert_eq!(client_handle.client.current_masternode_list().await.ok(), engine_list);
        let client = client_handle.client.clone();
        let blocking_list =
            tokio::task::spawn_blocking(move || client.latest_masternode_list_blocking())
                .await
                .expect("blocking accessor should not panic");
        assert_eq!(blocking_list, engine_list);

        let engine_coinbase = client_handle.engine.read().await.latest_coinbase().cloned();
        assert!(engine_coinbase.is_some());
        assert_eq!(client_handle.client.latest_coinbase().await, engine_coinbase);
    }

    // A lookup finds a listed quorum. A fresh sync holds too little history to
    // prove an unknown one absent, at the newest list or above it.
    {
        let (tip, llmq_type, quorum_hash) = {
            let engine = client_handle.engine.read().await;
            let list = engine.latest_masternode_list().expect("a masternode list");
            let (llmq_type, quorums) = list.quorums.iter().next().expect("a quorum type");
            let quorum_hash = *quorums.keys().next().expect("a quorum");
            (list.known_height, *llmq_type, quorum_hash)
        };
        let unknown = QuorumHash::from_byte_array([0xEE; 32]);
        let client = &client_handle.client;
        let quorum = client.get_quorum_at_height(tip, llmq_type, quorum_hash).await;
        assert_eq!(quorum.expect("a listed quorum").quorum_entry.quorum_hash, quorum_hash);
        assert!(matches!(
            client.get_quorum_at_height(tip, llmq_type, unknown).await,
            Err(SpvError::QuorumHistoryNotCovered(height)) if height == tip
        ));
        assert!(matches!(
            client.get_quorum_at_height(tip + 1, llmq_type, unknown).await,
            Err(SpvError::QuorumHistoryNotCovered(height)) if height == tip + 1
        ));
    }

    client_handle.stop().await;

    let final_progress = client_handle.client.progress().await;

    // Headers should also be synced
    let header_height = final_progress.headers().unwrap().current_height();
    assert!(
        header_height >= ctx.mn_ctx.expected_height,
        "Headers should sync to at least expected height: got {}, expected {}",
        header_height,
        ctx.mn_ctx.expected_height
    );

    // The client keeps its list, which is not current until a new run catches up.
    let client = client_handle.client.clone();
    assert_eq!(
        client.current_masternode_list().await,
        Err(MasternodeListNotCurrentError::NotRunning)
    );
    ctx.mn_ctx.controller.set_network_active(false);
    client_handle.run().await;
    assert_eq!(client.current_masternode_list().await, Err(MasternodeListNotCurrentError::Syncing));
    ctx.mn_ctx.controller.set_network_active(true);
    time::timeout(Duration::from_secs(SYNC_TIMEOUT), async {
        while client.check_masternode_list().await.is_err() {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the list is current once the new run catches up");

    // A read waiting for the engine does not return the list of a client that stopped meanwhile.
    time::timeout(Duration::from_secs(SYNC_TIMEOUT), async {
        let engine = client_handle.engine.write().await;
        let mut reading = pin!(client.current_masternode_list());
        // This runtime has one thread and no other task keeps the coordinator across an await, so
        // `progress` waits only once the read holds it and is waiting for the engine.
        loop {
            task::yield_now().await;
            assert!(poll!(reading.as_mut()).is_pending(), "the engine is locked");
            if poll!(pin!(client.progress())).is_pending() {
                break;
            }
        }
        let stopping = client.clone();
        let stopping = task::spawn(async move { stopping.stop().await });
        while client.is_running() {
            assert!(!stopping.is_finished(), "the stop must clear the flag");
            task::yield_now().await;
        }
        assert!(!stopping.is_finished(), "the read still holds the coordinator");
        drop(engine);
        assert_eq!(reading.await, Err(MasternodeListNotCurrentError::NotRunning));
        stopping.await.unwrap();
    })
    .await
    .expect("neither the read nor the stop may hang");
}

/// Sync masternode list, stop, restart with same storage twice without new blocks,
/// and verify each start rebuilds the first session's list and rotated cycles from storage, so an
/// InstantSend lock sent after it verifies.
#[tokio::test]
async fn test_masternode_list_sync_with_restart() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    // A live signing quorum, so the masternodes can lock a transaction after
    // the restart.
    ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");

    let (wallet, wallet_id) = create_wallet_from_controller(&ctx.mn_ctx);
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);

    // First sync
    tracing::info!("=== Starting first masternode sync ===");
    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;
    let first_mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    let first_height = first_mn_progress.current_height();

    let first_tip = {
        let engine = client_handle.engine.read().await;
        engine
            .masternode_lists
            .iter()
            .next_back()
            .map(|(height, list)| (*height, list.block_hash, list.masternodes.len()))
    };
    let first_cycles = client_handle.engine.read().await.rotated_quorums_per_cycle().clone();
    let (_, _, first_masternodes) =
        first_tip.expect("the first session must build a masternode list before testing restart");
    assert!(
        first_masternodes > 0,
        "the first session must have a masternode list before its persistence can be tested"
    );

    client_handle.stop().await;
    drop(client_handle);

    let after_first = storage_snapshot(ctx.storage_path());
    assert_storage_persisted(
        &after_first,
        &format!("after a first session that built {first_masternodes} masternode(s)"),
    );

    // Restart with same storage
    tracing::info!("=== Restarting with same storage ===");
    let mut client_handle = create_client(&config, Arc::clone(&wallet)).await;

    // Read before the run loop is spawned, so nothing has come off the network yet:
    // this is what the stored engine restored on its own.
    let restored_tip = {
        let engine = client_handle.engine.read().await;
        engine
            .masternode_lists
            .iter()
            .next_back()
            .map(|(height, list)| (*height, list.block_hash, list.masternodes.len()))
    };
    assert_eq!(
        restored_tip, first_tip,
        "startup must rebuild the first session's masternode list from storage, \
         not default and let a fresh dashd sync cover for it"
    );
    {
        let engine = client_handle.engine.read().await;
        let restored_cycles = engine.rotated_quorums_per_cycle();
        assert!(!restored_cycles.is_empty(), "a start must restore the stored rotated cycles");
        assert!(
            restored_cycles.iter().all(|(hash, cycle)| first_cycles.get(hash) == Some(cycle)),
            "a start must restore only the first session's cycles, unchanged"
        );
    }

    client_handle.run().await;

    // An InstantSend lock sent right after the restart, which the client may
    // receive before its start QRInfo.
    let addr = receive_address(&wallet, &wallet_id).await;
    let txid = ctx.mn_ctx.controller.send_to_address(&addr, Amount::from_sat(50_000_000));
    wait_for_controller_islock(&mut ctx.mn_ctx, &txid, 60).await;

    let second_mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    let second_height = second_mn_progress.current_height();

    let lock = wait_for_instant_lock_received(
        &mut client_handle.sync_event_receiver,
        txid,
        true,
        SYNC_TIMEOUT,
    )
    .await;
    {
        let engine = client_handle.engine.read().await;
        assert!(
            engine.rotated_quorums_of_cycle(&lock.cyclehash).is_some(),
            "the lock is accepted against a stored cycle"
        );
        assert_all_rotated_quorums_verified(&engine);
    }

    assert_eq!(
        second_height, first_height,
        "Masternode sync height should be identical after restart"
    );
    assert_eq!(
        second_mn_progress.state(),
        SyncState::Synced,
        "Should reach Synced state after restart"
    );

    let after_second = storage_snapshot(ctx.storage_path());
    assert_storage_did_not_shrink(&after_first, &after_second, "masternode restart");

    client_handle.stop().await;
    drop(client_handle);

    // The second session stored the engine again at the same tip, in place of
    // the first session's snapshot.
    let client_handle = create_client(&config, Arc::clone(&wallet)).await;
    let restored_tip = {
        let engine = client_handle.engine.read().await;
        engine
            .masternode_lists
            .iter()
            .next_back()
            .map(|(height, list)| (*height, list.block_hash, list.masternodes.len()))
    };
    assert_eq!(restored_tip, first_tip, "a second restart must still restore the stored list");
}

/// Sync to pre-generated height, generate new blocks, verify incremental update.
///
/// Exercises the SPV's incremental masternode-list update path when new headers
/// arrive. Only needs the controller as a peer since this path does not depend
/// on live masternodes, ChainLocks, or IS signing.
#[tokio::test]
async fn test_masternode_list_sync_with_new_blocks() {
    let Some(ctx) = TestContext::new(true).await else {
        return;
    };

    let initial_height = ctx.mn_ctx.expected_height;
    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);

    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    // Wait for initial masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);
    tracing::info!(
        "Initial sync complete at height {}, generating new blocks...",
        mn_progress.current_height()
    );

    // Generate new blocks on the controller
    let blocks_to_generate = 10;
    let addr = ctx.mn_ctx.controller.get_new_address();
    ctx.mn_ctx.controller.generate_blocks(blocks_to_generate, &addr);

    let expected_new_height = initial_height + blocks_to_generate as u32;
    tracing::info!(
        "Generated {} blocks, waiting for SPV update to height {}",
        blocks_to_generate,
        expected_new_height
    );

    // Wait for the SPV client to sync to the expected height
    let updated_height = wait_for_mn_state_event_above(
        &mut client_handle.sync_event_receiver,
        expected_new_height - 1,
        SYNC_TIMEOUT,
    )
    .await;

    assert!(
        updated_height >= expected_new_height,
        "Updated height {} should be >= expected {}",
        updated_height,
        expected_new_height
    );

    tracing::info!(
        "Incremental update verified: initial={}, updated={}",
        initial_height,
        updated_height
    );

    client_handle.stop().await;
}

/// Mine multiple DKG cycles while the SPV client is connected and verify it keeps up.
///
/// Starts the full masternode network, syncs to the pre-generated height, then
/// orchestrates 3 complete DKG cycles (6 phases + commitment each). After each
/// cycle, verifies the SPV client receives a MasternodeStateUpdated event at
/// the new height.
#[tokio::test]
async fn test_masternode_list_sync_with_quorum_rotation() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);

    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    // Wait for initial masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);
    let mut last_height = mn_progress.current_height();
    tracing::info!("Initial sync complete at height {}", last_height);

    // Mine 3 DKG cycles and verify the SPV client keeps up after each
    let num_cycles = 3;
    let mut prev_stored_cycles: usize = {
        let engine = client_handle.engine.read().await;
        engine.rotated_quorums_per_cycle().len()
    };
    for cycle in 1..=num_cycles {
        tracing::info!("Starting DKG cycle {}/{}...", cycle, num_cycles);

        // Snapshot the highest stored-cycle boundary height before mining.
        // The new DKG cycle's stored_cycle_height is always pre_dkg_max_cycle +
        // dkg_interval, so waiting for stored_cycle_height > pre_dkg_max_cycle
        // synchronizes precisely on the new cycle rather than on an early
        // Incremental event that fires before the QRInfo window opens.
        let pre_dkg_max_cycle: u32 = {
            let engine = client_handle.engine.read().await;
            let mut max_cycle = 0;
            for cycle_hash in engine.rotated_quorums_per_cycle().keys() {
                let height = engine.height_of(cycle_hash).await.expect("the headers read");
                max_cycle = max_cycle.max(height.unwrap_or(0));
            }
            max_cycle
        };

        let progress = client_handle.progress_receiver.clone();
        let (next_ctx, quorum_hash) = task::spawn_blocking(move || {
            let quorum_hash = ctx
                .mn_ctx
                .mine_dkg_cycle_with_hook(|_, height| {
                    let window = LLMQType::LlmqtypeTestDIP0024.get_dkg_window_for_height(height);
                    if height != window.mining_start {
                        return;
                    }
                    // Let the client consume the first slot before the next one can be mined.
                    let start = Instant::now();
                    while progress.borrow().masternodes().unwrap().current_height() < height {
                        assert!(start.elapsed() < Duration::from_secs(SYNC_TIMEOUT));
                        thread::sleep(Duration::from_millis(50));
                    }
                })
                .unwrap_or_else(|| panic!("DKG cycle {cycle} failed"));
            (ctx, quorum_hash)
        })
        .await
        .unwrap();
        ctx = next_ctx;

        // Wait for the SPV client to sync the new masternode state.
        // Using wait_for_mn_state_with_stored_cycle_above instead of
        // wait_for_mn_state_event_above to avoid returning on Incremental events
        // that fire before the QRInfo window for the new cycle opens.
        let updated_height = wait_for_mn_state_with_stored_cycle_above(
            &mut client_handle.sync_event_receiver,
            pre_dkg_max_cycle,
            SYNC_TIMEOUT,
        )
        .await;

        assert!(
            updated_height > last_height,
            "Cycle {}: updated height {} should be greater than previous {}",
            cycle,
            updated_height,
            last_height
        );

        time::timeout(Duration::from_secs(SYNC_TIMEOUT), async {
            loop {
                let complete = client_handle
                    .engine
                    .read()
                    .await
                    .rotated_quorums_per_cycle()
                    .get(&quorum_hash)
                    .is_some_and(|quorums| {
                        quorums.len()
                            == LLMQType::LlmqtypeTestDIP0024.active_quorum_count() as usize
                    });
                if complete {
                    break;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the later commitment must fill the cycle's remaining slot");

        // After each successful DKG cycle, the stored rotation cycle count
        // must not shrink and must reach at least `cycle` distinct entries.
        // Then verify every stored rotated quorum is `Verified`.
        let stored_cycles = {
            let engine = client_handle.engine.read().await;
            let stored = engine.rotated_quorums_per_cycle().len();
            assert!(
                stored >= prev_stored_cycles,
                "Cycle {}: rotated_quorums_per_cycle shrank from {} to {}",
                cycle,
                prev_stored_cycles,
                stored
            );
            assert!(
                stored >= cycle as usize,
                "Cycle {}: expected at least {} stored rotation cycles, got {}",
                cycle,
                cycle,
                stored
            );
            assert_all_rotated_quorums_verified(&engine);
            stored
        };
        prev_stored_cycles = stored_cycles;

        tracing::info!(
            "Cycle {}/{} verified: height {} -> {}, quorum={}, stored_cycles={}",
            cycle,
            num_cycles,
            last_height,
            updated_height,
            quorum_hash,
            stored_cycles
        );
        last_height = updated_height;
    }

    client_handle.stop().await;
}

/// Starting the SPV client *after* a freshly-mined DIP0024 cycle forces the
/// initial QRInfo to carry `tip_diff_has_rotating_quorums=true`, and a fresh
/// engine has no prior entries in `rotated_quorums_per_cycle`. Under those
/// conditions `feed_qr_info` exercises both storage paths against cycles
/// never before stored:
///
/// - Current-cycle path stores the tip cycle (the freshly-mined one).
/// - `validate_and_store_previous_cycle_quorums` stores the cycle whose
///   quorums live on `masternode_lists[h]` (post-fix) or on
///   `masternode_lists[h-c]` (pre-fix).
///
/// Regtest DIP0024 ships mn_lists at `[h-4c, h-3c, h-2c, h-c, h]` in the
/// QRInfo. Post-fix the previous-cycle target's reconstruction lands inside
/// that window and succeeds. Pre-fix it lands one cycle deeper than shipped
/// (`h-5c`), `find_rotated_masternodes_for_quorums` returns
/// `RequiredMasternodeListNotPresent`, and `from_validation_error` maps it to
/// `Skipped` — the outer match at `mod.rs:596` silently returns `Ok(())`
/// without storing anything. `rotated_quorums_per_cycle.len()` ends at 1
/// (tip cycle only), not 2.
///
/// This test catches the work-block-pick regression that
/// `test_masternode_list_sync_with_quorum_rotation` can't see because its
/// initial sync runs with tip *before* a mining window (current-cycle path
/// stores the most recent cycle, previous-cycle path lands on the same
/// already-stored cycle → both fix variants converge to `len == 1`).
#[tokio::test]
async fn test_rotated_quorums_stored_when_sync_starts_post_dkg() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    // Mine one full DIP0024 cycle before the SPV client starts. The initial
    // QRInfo will then have tip past the mining window but inside the same
    // DKG cycle, so `mn_list_diff_tip` carries the freshly-mined cycle's
    // rotating commitments.
    let fresh_cycle_quorum_hash = ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");
    tracing::info!(
        "Pre-SPV DKG cycle mined, quorum_hash={}, starting SPV client…",
        fresh_cycle_quorum_hash
    );

    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);
    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);

    {
        let engine = client_handle.engine.read().await;
        let stored = engine.rotated_quorums_per_cycle().len();
        assert!(
            stored >= 2,
            "Initial QRInfo should store both the freshly-mined tip cycle and \
             the previous cycle from `mn_list[h]`; got {} entries. Pre-fix this \
             silently skips the previous cycle because it targets `mn_list[h-c]` \
             whose cycle needs a quarter mn_list deeper than the QRInfo ships.",
            stored
        );
        assert_all_rotated_quorums_verified(&engine);
        let mut heights: Vec<u32> = Vec::new();
        for cycle_hash in engine.rotated_quorums_per_cycle().keys() {
            heights.extend(engine.height_of(cycle_hash).await.expect("the headers read"));
        }
        heights.sort_unstable();
        heights.dedup();
        assert!(
            heights.len() >= 2,
            "Stored cycles should map to at least 2 distinct block heights, got {:?}",
            heights
        );
    }

    client_handle.stop().await;
}

/// End-to-end masternode sync test: initial sync, DKG cycle, and ChainLock.
///
/// Starts the full masternode network with rotated quorum verification enabled.
/// After initial sync, validates the masternode list against the pre-generated
/// metadata, mines a new DKG cycle, verifies the SPV client picks up the update,
/// then mines blocks and waits for a ChainLock to propagate.
#[tokio::test]
async fn test_masternode_list_sync_end_to_end() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let expected_masternodes = ctx.mn_ctx.metadata.masternodes.len();
    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);

    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    // Wait for initial masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);
    let initial_height = mn_progress.current_height();
    tracing::info!("Initial sync complete at height {}", initial_height);

    // Validate MN list matches pre-generated metadata
    {
        let engine = client_handle.engine.read().await;

        let latest_list = engine.latest_masternode_list().expect("Should have a masternode list");
        assert_eq!(
            latest_list.masternodes.len(),
            expected_masternodes,
            "Should have {} masternodes, got {}",
            expected_masternodes,
            latest_list.masternodes.len()
        );

        // Verify each pro_tx_hash from metadata is present
        for mn_info in &ctx.mn_ctx.metadata.masternodes {
            let pro_tx_hash: dashcore::ProTxHash =
                mn_info.pro_tx_hash.parse().unwrap_or_else(|e| {
                    panic!("Failed to parse pro_tx_hash {}: {}", mn_info.pro_tx_hash, e)
                });
            assert!(
                latest_list.masternodes.contains_key(&pro_tx_hash),
                "Masternode {} not found in engine's list",
                mn_info.pro_tx_hash
            );
        }

        // Non-rotating quorums (llmq_test, type 100)
        let non_rotating_quorums =
            latest_list.quorums.get(&LLMQType::LlmqtypeTest).map(|q| q.len()).unwrap_or(0);
        assert!(non_rotating_quorums > 0, "Should have llmq_test (type 100) quorums");

        let rotated_quorum_cycles = engine.rotated_quorums_per_cycle().len();
        assert!(rotated_quorum_cycles > 0, "Should have rotated quorum cycles from initial QRInfo");

        // Every quorum in `rotated_quorums_per_cycle` must be Verified.
        // That structure is the authoritative map of validated rotating
        // quorums used for IS lock verification.
        assert_all_rotated_quorums_verified(&engine);
        tracing::info!(
            "All rotated quorums across {} cycles verified",
            engine.rotated_quorums_per_cycle().len()
        );

        // Non-rotating quorums in the latest MN list must be Verified.
        // Older historical quorums (from previous cycles) may remain
        // Unknown in `quorum_statuses` because validation only runs on
        // the latest MN list; that's fine — they're no longer active.
        if let Some(latest_quorums) = latest_list.quorums.get(&LLMQType::LlmqtypeTest) {
            for (quorum_hash, entry) in latest_quorums {
                assert!(
                    matches!(entry.verified, LLMQEntryVerificationStatus::Verified),
                    "Non-rotating quorum {} in latest MN list should be Verified, got {}",
                    quorum_hash,
                    entry.verified
                );
            }
        }

        tracing::info!(
            "Validated: {} masternodes, {} non-rotating quorums, {} rotated quorum cycles",
            latest_list.masternodes.len(),
            non_rotating_quorums,
            rotated_quorum_cycles,
        );
    }

    // Snapshot rotated_quorums_per_cycle before the DKG cycle so we can
    // assert the count grew once the SPV has fully validated the new cycle.
    let prev_stored_cycles = {
        let engine = client_handle.engine.read().await;
        engine.rotated_quorums_per_cycle().len()
    };

    // Mine a DKG cycle and verify the SPV client picks up the update
    tracing::info!("Mining DKG cycle...");
    let _quorum_hash = ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");

    // Wait for the newly mined DKG cycle to be fully stored and verified.
    // The QRInfo for this cycle emits stored_cycle_height == initial_height (408 in
    // regtest), so we gate on >= initial_height by passing initial_height - 1 as the
    // lower bound. Using wait_for_mn_state_event_above here would consume this event
    // before the stored-cycle check could see it, so we combine both waits into one.
    // Bump mocktime to nudge the tick handler in case a catch-up QRInfo is pending.
    ctx.mn_ctx.bump_mocktime(30);
    let updated_height = wait_for_mn_state_with_stored_cycle_above(
        &mut client_handle.sync_event_receiver,
        initial_height.saturating_sub(1),
        SYNC_TIMEOUT,
    )
    .await;
    assert!(
        updated_height > initial_height,
        "Post-DKG height {} should be greater than initial {}",
        updated_height,
        initial_height
    );

    // Verify engine has masternode list at the new height with new cycle stored
    {
        let engine = client_handle.engine.read().await;
        let latest_list = engine.latest_masternode_list().expect("Should have a masternode list");
        assert_eq!(
            latest_list.masternodes.len(),
            expected_masternodes,
            "MN count should remain {} after DKG",
            expected_masternodes
        );
        let stored = engine.rotated_quorums_per_cycle().len();
        assert!(
            stored > prev_stored_cycles,
            "Expected rotated_quorums_per_cycle to grow by at least 1 after DKG: \
             prev={}, got={}",
            prev_stored_cycles,
            stored
        );
        tracing::info!(
            "Post-DKG rotated quorum cycles: prev={}, now={}",
            prev_stored_cycles,
            stored
        );
    }
    tracing::info!("Post-DKG verified at height {}", updated_height);

    // Mine blocks and wait for ChainLock — required, not optional.
    // After a completed DKG cycle, the llmq_test quorum should be signing ChainLocks.
    tracing::info!("Mining blocks and waiting for ChainLock...");
    let cl_height = ctx
        .mn_ctx
        .mine_blocks_and_wait_for_chainlock(3, 60)
        .expect("ChainLock should be produced after DKG cycle completion");

    tracing::info!("ChainLock received at height {}", cl_height);

    // Wait for the SPV ChainLock manager to validate the new ChainLock.
    let cl_sync_height = wait_for_chainlock_height_at_least(
        &mut client_handle.progress_receiver,
        cl_height,
        SYNC_TIMEOUT,
    )
    .await;
    assert!(
        cl_sync_height >= cl_height,
        "SPV should sync to at least ChainLock height {}, got {}",
        cl_height,
        cl_sync_height
    );
    tracing::info!("SPV synced to ChainLocked height {}", cl_sync_height);

    client_handle.stop().await;
}

/// A non-rotating quorum mined after the client synced, whose work block lies
/// at or below the height of that first sync, is `Verified` in every list the
/// client publishes it in.
///
/// Once synced, the client follows the tip with one `GetMnListDiff` per block,
/// so it holds a list for every block after the sync but none for the blocks
/// before it. The first quorum mined after the sync has its work block
/// (`quorum height - QUORUM_MEMBER_LIST_OFFSET`) among those, and a tip update
/// that does not fetch it leaves the quorum `Skipped(MissedList)` until the
/// next QRInfo, about 12 hours later on mainnet and testnet. Regtest fires a
/// QRInfo in every cycle's mining window, so this checks each list at the
/// moment the client publishes it rather than the state after the cycle.
///
/// The client's tasks must keep running while the test thread mines blocks,
/// hence the multi-threaded runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_quorum_mined_after_start_is_verified_on_arrival() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    // Stop the chain a few blocks short of the next cycle, past the work block
    // of the quorum that cycle mines. Each block waits for its ChainLock, as
    // `mine_dkg_cycle`'s alignment blocks do.
    let interval = ctx.mn_ctx.metadata.dkg_interval;
    let next_quorum_height = (ctx.mn_ctx.expected_height / interval + 1) * interval;
    let start_height = next_quorum_height - QUORUM_MEMBER_LIST_OFFSET / 2;
    if let Some(blocks) = start_height.checked_sub(ctx.mn_ctx.expected_height) {
        let chainlocked_height = ctx.mn_ctx.mine_blocks_and_wait_for_chainlock(blocks.into(), 15);
        assert_eq!(chainlocked_height, Some(start_height), "the masternodes must sign ChainLocks");
    }

    let wallet = create_dummy_wallet();
    let config =
        create_mn_test_config(ctx.storage_path().to_path_buf(), ctx.mn_ctx.controller_addr);
    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);

    let synced_height = mn_progress.current_height();
    assert!(
        next_quorum_height - QUORUM_MEMBER_LIST_OFFSET <= synced_height,
        "the next quorum (height {next_quorum_height}) must have its work block at or below the \
         synced height {synced_height} for this test to cover the first quorum after the start"
    );

    // Record the quorum statuses of every list the client publishes, at the
    // height it publishes it. The observer reads the engine after the event,
    // so a later QRInfo could already have verified the quorum in that list;
    // the tip-update check below rules out the common case.
    let mut events = client_handle.sync_event_receiver.resubscribe();
    let engine = Arc::clone(&client_handle.engine);
    let published = Arc::new(Mutex::new(Vec::new()));
    let newest_published = Arc::new(AtomicU32::new(0));
    let observer = tokio::spawn({
        let published = Arc::clone(&published);
        let newest_published = Arc::clone(&newest_published);
        async move {
            while let Ok(event) = events.recv().await {
                let SyncEvent::MasternodeStateUpdated {
                    height,
                    qr_info_result,
                } = event
                else {
                    continue;
                };
                let statuses: Option<Vec<(QuorumHash, LLMQEntryVerificationStatus)>> =
                    engine.read().await.masternode_lists.get(&height).map(|list| {
                        list.quorums
                            .get(&LLMQType::LlmqtypeTest)
                            .into_iter()
                            .flatten()
                            .map(|(hash, quorum)| (*hash, quorum.verified.clone()))
                            .collect()
                    });
                if let Some(statuses) = statuses {
                    published.lock().await.push((height, qr_info_result.is_none(), statuses));
                }
                // Only now may the mining hook go on: a later block, or a QRInfo
                // it brings, must not reach the list before it is recorded.
                newest_published.fetch_max(height, Ordering::SeqCst);
            }
        }
    });

    // The cycle's llmq_test commitment goes into its first phase-6 block
    // (`mine_dkg_cycle` waits until the controller would mine it), the last
    // block before the DIP24 mining window opens and the client asks for a
    // QRInfo. Mining the next block only once the client published that one
    // keeps the two out of one header batch.
    let llmq_test_window = LLMQType::LlmqtypeTest.dkg_window_at_cycle(0).mining_start;
    let dip24_window = LLMQType::LlmqtypeTestDIP0024.dkg_window_at_cycle(0).mining_start;
    assert!(llmq_test_window < dip24_window, "the llmq_test window must open first");
    let before_dip24_window = next_quorum_height + dip24_window - 1;
    let quorum_hash = ctx
        .mn_ctx
        .mine_dkg_cycle_with_hook(|_, height| {
            if height != before_dip24_window {
                return;
            }
            let start = Instant::now();
            while newest_published.load(Ordering::SeqCst) < height {
                assert!(
                    start.elapsed() < Duration::from_secs(SYNC_TIMEOUT),
                    "the client published no list at {height} within {SYNC_TIMEOUT}s"
                );
                thread::sleep(Duration::from_millis(50));
            }
        })
        .expect("DKG cycle should succeed");
    let tip = ctx
        .mn_ctx
        .controller
        .try_rpc_call("getblockcount", &[])
        .and_then(|count| count.as_u64())
        .expect("getblockcount") as u32;
    wait_for_mn_state_event_above(&mut client_handle.sync_event_receiver, tip - 1, SYNC_TIMEOUT)
        .await;
    client_handle.stop().await;
    observer.abort();
    let published = std::mem::take(&mut *published.lock().await);

    let quorum_hash = QuorumHash::from_byte_array(quorum_hash.to_byte_array());
    let arrivals: Vec<_> = published
        .iter()
        .filter_map(|(height, tip_update, statuses)| {
            let (_, status) = statuses.iter().find(|(hash, _)| *hash == quorum_hash)?;
            Some((*height, *tip_update, status))
        })
        .collect();
    // The llmq_test mining window opens before the DIP24 one, in which the
    // client fires QRInfo, so a tip update should bring the commitment. A
    // QRInfo fetches the work-block lists itself and would not cover the fix.
    // (A list published after every QRInfo attempt failed also carries no
    // result, which this cannot tell apart.)
    assert!(
        arrivals.first().is_some_and(|(_, tip_update, _)| *tip_update),
        "the llmq_test quorum {quorum_hash} must first reach the client through a tip update, \
         got {arrivals:?}"
    );
    let unverified: Vec<_> = arrivals
        .iter()
        .filter(|(_, _, status)| **status != LLMQEntryVerificationStatus::Verified)
        .collect();
    assert!(
        unverified.is_empty(),
        "the llmq_test quorum {quorum_hash} mined after the start must be Verified in every \
         published list, got {unverified:?} (synced at {synced_height})"
    );
}
