//! Masternode list sync tests using dashd.
//!
//! These tests verify SPV masternode list synchronization against a pre-generated
//! regtest masternode network (1 controller + 4 masternodes with DKG cycles).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use dash_spv::test_utils::MasternodeTestContext;
use std::collections::BTreeSet;

use dash_mnlist::{ListView, QuorumState};
use dash_spv::bridge::platform::{coinbase_payload, list_view, quorum_entry};
use dash_spv::client::mn_status::MnStatus;
use dash_spv::error::SpvError;
use dash_spv::{MasternodeListNotCurrentError, ProgressPercentage, SyncEvent, SyncState};
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::{LLMQType, QUORUM_MEMBER_LIST_OFFSET};
use dashcore::{Amount, QuorumHash};
use tokio::sync::{watch, Mutex};
use tokio::time;

use super::helpers::{
    assert_all_rotated_quorums_verified, assert_storage_did_not_shrink, assert_storage_persisted,
    cycle_heights, quorums_of, rotated_cycle_heights, storage_snapshot,
    wait_for_chainlock_height_at_least, wait_for_filter_headers_sync,
    wait_for_instant_lock_received, wait_for_masternode_sync, wait_for_mn_state_event,
    wait_for_mn_state_event_above, wait_for_rotated_cycle_above,
};
use super::setup::{
    create_and_start_client, create_client, create_dummy_wallet, create_mn_test_config,
    create_wallet_from_controller, receive_address, wait_for_controller_islock, ClientHandle,
    TestContext, SYNC_TIMEOUT,
};

/// The list's tip: its height, block and masternode count.
fn list_tip(list: &ListView) -> (u32, [u8; 32], usize) {
    (list.height, *list.block_hash.as_bytes(), list.sml.len())
}

/// The quorum hashes of the list's rotated quorums.
fn rotated_hashes(list: &ListView) -> BTreeSet<[u8; 32]> {
    quorums_of(list, LLMQType::LlmqtypeTestDIP0024)
        .map(|(q, _)| *q.quorum_hash().as_bytes())
        .collect()
}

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
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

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

    // The owner must hold a masternode list whose entry count matches the
    // pre-generated network metadata. A successful sync that ends with an
    // empty list indicates the MnListDiff/QRInfo plumbing dropped data.
    {
        let latest_list = client_handle.list().await;
        assert!(
            !latest_list.sml.is_empty(),
            "The owner should have at least one masternode after sync"
        );
        assert_eq!(
            latest_list.sml.len(),
            expected_masternodes,
            "The owner's masternode count {} should match pre-generated metadata count {}",
            latest_list.sml.len(),
            expected_masternodes,
        );
    }

    // The client accessors return the list built from the owner's status, from both async and
    // blocking callers, and the coinbase the engine proved for it.
    {
        client_handle.list().await;
        let status = client_handle.mn_status().await;
        let (view, (list, blocking_list, coinbase)) = bracketed(&status, || async {
            let client = client_handle.client.clone();
            let blocking =
                tokio::task::spawn_blocking(move || client.latest_masternode_list_blocking())
                    .await
                    .expect("blocking accessor should not panic");
            (
                client_handle.client.latest_masternode_list().await,
                blocking,
                client_handle.client.latest_coinbase().await,
            )
        })
        .await;
        let expected = list_view(&view).expect("the owner's list crosses");
        assert_eq!(list.as_ref(), Some(&expected));
        assert_eq!(blocking_list.as_ref(), Some(&expected));

        let proved = view.coinbase.as_deref().expect("the owner's list has a coinbase");
        let coinbase = coinbase.expect("a coinbase");
        assert_eq!(coinbase, coinbase_payload(proved).expect("the coinbase crosses"));
        assert_eq!(coinbase.height, view.height);
        assert_eq!(expected.masternode_merkle_root, Some(coinbase.merkle_root_masternode_list));

        client_handle.wait_for_current_list().await;
        let client = &client_handle.client;
        let current = client.current_masternode_list().await.expect("a current list");
        assert_eq!(current.known_height, view.height);

        // A lookup finds a listed quorum, and tells an unknown one apart from a height above the
        // lists.
        let llmq_type = LLMQType::LlmqtypeTest;
        let quorums = expected.quorums.get(&llmq_type).expect("the quorums of the test type");
        let quorum_hash = *quorums.keys().next().expect("a quorum");
        let unknown = QuorumHash::from_byte_array([0xEE; 32]);
        let found = client.get_quorum_at_height(view.height, llmq_type, quorum_hash).await;
        assert_eq!(found.expect("a listed quorum").quorum_entry.quorum_hash, quorum_hash);
        let absent = client.get_quorum_at_height(view.height, llmq_type, unknown).await;
        assert!(
            matches!(&absent, Err(SpvError::QuorumLookupError(m)) if m.starts_with("not found: ")),
            "{absent:?}"
        );
        let above = client.get_quorum_at_height(view.height + 1, llmq_type, unknown).await;
        assert!(
            matches!(&above, Err(SpvError::QuorumUnavailable(m)) if m.starts_with("unavailable: ")),
            "{above:?}"
        );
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
    assert!(client.latest_masternode_list().await.is_some());
    assert_eq!(
        client.current_masternode_list().await,
        Err(MasternodeListNotCurrentError::NotRunning)
    );
    ctx.mn_ctx.controller.set_network_active(false);
    client_handle.run().await;
    assert_eq!(client.current_masternode_list().await, Err(MasternodeListNotCurrentError::Syncing));
    ctx.mn_ctx.controller.set_network_active(true);
    client_handle.wait_for_current_list().await;
    drop(client);
    client_handle.shutdown().await;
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
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

    // First sync
    tracing::info!("=== Starting first masternode sync ===");
    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;
    let first_mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    let first_height = first_mn_progress.current_height();
    // Filter headers sync alongside the masternode list, and the first session must store them.
    let filter_headers =
        wait_for_filter_headers_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert!(
        filter_headers.current_height() >= first_height,
        "filter headers must reach the masternode list's height before the first stop"
    );

    let first_list = client_handle.list().await;
    let first_tip = list_tip(&first_list);
    let first_cycles = rotated_hashes(&first_list);
    let (_, _, first_masternodes) = first_tip;
    assert!(
        first_masternodes > 0,
        "the first session must have a masternode list before its persistence can be tested"
    );

    client_handle.shutdown().await;

    let after_first = storage_snapshot(ctx.storage_path());
    assert_storage_persisted(
        &after_first,
        &format!("after a first session that built {first_masternodes} masternode(s)"),
    );

    // Restart with same storage
    tracing::info!("=== Restarting with same storage ===");
    let mut client_handle = create_client(&config, Arc::clone(&wallet)).await;

    client_handle.run().await;

    // No engine exists before the owner's open: read the list it opened, before any block is
    // mined, which is what the stored engine restored on its own.
    let restored = client_handle.list().await;
    assert_eq!(
        list_tip(&restored),
        first_tip,
        "startup must rebuild the first session's masternode list from storage, \
         not default and let a fresh dashd sync cover for it"
    );
    {
        let restored_cycles = rotated_hashes(&restored);
        assert!(!restored_cycles.is_empty(), "a start must restore the stored rotated cycles");
        assert!(
            restored_cycles.is_subset(&first_cycles),
            "a start must restore only the first session's cycles, unchanged"
        );
    }

    // An InstantSend lock sent right after the restart, which the client may
    // receive before its start QRInfo.
    let addr = receive_address(&wallet, &wallet_id).await;
    let txid = ctx
        .blocking(move |mn| mn.controller.send_to_address(&addr, Amount::from_sat(50_000_000)))
        .await;
    wait_for_controller_islock(&mut ctx, &txid, 60).await;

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
        let list = client_handle.list().await;
        assert!(
            rotated_hashes(&list).contains(&lock.cyclehash.to_byte_array()),
            "the lock is accepted against a stored cycle"
        );
        assert_all_rotated_quorums_verified(&list);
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

    client_handle.shutdown().await;

    let after_second = storage_snapshot(ctx.storage_path());
    assert_storage_did_not_shrink(&after_first, &after_second, "masternode restart");

    // The second session stored the engine again at the same tip, in place of
    // the first session's snapshot.
    let mut client_handle = create_client(&config, Arc::clone(&wallet)).await;
    client_handle.run().await;
    let restored = client_handle.list().await;
    assert_eq!(
        list_tip(&restored),
        first_tip,
        "a second restart must still restore the stored list"
    );
    client_handle.shutdown().await;
}

/// Sync to pre-generated height, generate new blocks, verify incremental update.
///
/// Exercises the SPV's incremental masternode-list update path when new headers
/// arrive. Only needs the controller as a peer since this path does not depend
/// on live masternodes, ChainLocks, or IS signing.
#[tokio::test]
async fn test_masternode_list_sync_with_new_blocks() {
    let Some(mut ctx) = TestContext::new(true).await else {
        return;
    };

    let initial_height = ctx.mn_ctx.expected_height;
    let wallet = create_dummy_wallet();
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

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
    ctx.blocking(move |mn| {
        let addr = mn.controller.get_new_address();
        mn.controller.generate_blocks(blocks_to_generate, &addr)
    })
    .await;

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

    client_handle.shutdown().await;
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
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    // Wait for initial masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);
    let mut last_height = mn_progress.current_height();
    tracing::info!("Initial sync complete at height {}", last_height);

    // Mine 3 DKG cycles and verify the SPV client keeps up after each
    let num_cycles = 3;
    let mut status = client_handle.mn_status().await;
    for cycle in 1..=num_cycles {
        tracing::info!("Starting DKG cycle {}/{}...", cycle, num_cycles);

        // The newest rotation cycle the owner's list holds before mining: the new cycle's
        // base is above it.
        let pre_dkg_max_cycle: u32 = {
            let list = status.borrow().snapshot.list.clone();
            match list {
                Some(list) => cycle_heights(&mut ctx, &list).await.pop().unwrap_or(0),
                None => 0,
            }
        };

        let quorum_hash = ctx
            .blocking(|mn| mn.mine_dkg_cycle())
            .await
            .unwrap_or_else(|e| panic!("DKG cycle {} failed: {}", cycle, e));

        // Wait for the owner's list to hold the new cycle, every rotated quorum verified.
        let updated_height =
            wait_for_rotated_cycle_above(&mut status, &mut ctx, pre_dkg_max_cycle, SYNC_TIMEOUT)
                .await;

        assert!(
            updated_height > last_height,
            "Cycle {}: updated height {} should be greater than previous {}",
            cycle,
            updated_height,
            last_height
        );

        let newest_cycle = {
            let list = status.borrow().snapshot.list.clone().expect("a list");
            assert_all_rotated_quorums_verified(&list);
            cycle_heights(&mut ctx, &list).await.last().copied()
        };
        assert!(
            newest_cycle.is_some_and(|h| h > pre_dkg_max_cycle),
            "Cycle {cycle}: the newest rotation cycle {newest_cycle:?} should be above {pre_dkg_max_cycle}"
        );

        tracing::info!(
            "Cycle {}/{} verified: height {} -> {}, quorum={}, newest_cycle={:?}",
            cycle,
            num_cycles,
            last_height,
            updated_height,
            quorum_hash,
            newest_cycle
        );
        last_height = updated_height;
    }

    client_handle.shutdown().await;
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
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);
    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);

    {
        // The list holds the active rotated quorums, at most `signingActiveQuorumCount` of
        // them, so one cycle: the freshly-mined one.
        let list = client_handle.list().await;
        assert!(
            rotated_hashes(&list).contains(&fresh_cycle_quorum_hash.to_byte_array()),
            "The initial sync's list should hold the freshly-mined cycle {fresh_cycle_quorum_hash}; \
             got cycles at {:?}",
            rotated_cycle_heights(&list, &ctx.mn_ctx.controller)
        );
        assert_all_rotated_quorums_verified(&list);
    }

    client_handle.shutdown().await;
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
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

    let mut client_handle = create_and_start_client(&config, Arc::clone(&wallet)).await;

    // Wait for initial masternode sync
    let mn_progress =
        wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    assert_eq!(mn_progress.state(), SyncState::Synced);
    let initial_height = mn_progress.current_height();
    tracing::info!("Initial sync complete at height {}", initial_height);

    // Validate MN list matches pre-generated metadata
    let prev_newest_cycle = {
        let latest_list = client_handle.list().await;
        assert_eq!(
            latest_list.sml.len(),
            expected_masternodes,
            "Should have {} masternodes, got {}",
            expected_masternodes,
            latest_list.sml.len()
        );

        // Verify each pro_tx_hash from metadata is present, both in Core's byte-reversed hex
        for mn_info in &ctx.mn_ctx.metadata.masternodes {
            assert!(
                latest_list
                    .sml
                    .entries()
                    .iter()
                    .any(|e| e.pro_reg_tx_hash.to_string() == mn_info.pro_tx_hash),
                "Masternode {} not found in the owner's list",
                mn_info.pro_tx_hash
            );
        }

        // Non-rotating quorums (llmq_test, type 100), each Verified in the newest list.
        let non_rotating: Vec<_> = quorums_of(&latest_list, LLMQType::LlmqtypeTest).collect();
        assert!(!non_rotating.is_empty(), "Should have llmq_test (type 100) quorums");
        for (q, state) in &non_rotating {
            assert!(
                matches!(state, Some(QuorumState::Verified(_))),
                "Non-rotating quorum {:?} in the newest list should be Verified, got {state:?}",
                q.quorum_hash(),
            );
        }

        let cycles = cycle_heights(&mut ctx, &latest_list).await;
        assert!(!cycles.is_empty(), "Should have rotated quorum cycles from initial QRInfo");
        assert_all_rotated_quorums_verified(&latest_list);
        tracing::info!(
            "Validated: {} masternodes, {} non-rotating quorums, rotated quorum cycles at {:?}",
            latest_list.sml.len(),
            non_rotating.len(),
            cycles,
        );
        cycles.last().copied().unwrap_or(0)
    };

    // Mine a DKG cycle and verify the SPV client picks up the update
    tracing::info!("Mining DKG cycle...");
    let _quorum_hash =
        ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");

    // Wait for the newly mined DKG cycle to be stored and verified. Bump mocktime to nudge the
    // tick handler in case a catch-up QRInfo is pending.
    ctx.blocking(|mn| mn.bump_mocktime(30)).await;
    let mut status = client_handle.mn_status().await;
    let updated_height =
        wait_for_rotated_cycle_above(&mut status, &mut ctx, prev_newest_cycle, SYNC_TIMEOUT).await;
    assert!(
        updated_height > initial_height,
        "Post-DKG height {} should be greater than initial {}",
        updated_height,
        initial_height
    );

    // Verify the owner has a masternode list at the new height
    {
        let latest_list = status.borrow().snapshot.list.clone().expect("a list");
        assert_eq!(
            latest_list.sml.len(),
            expected_masternodes,
            "MN count should remain {} after DKG",
            expected_masternodes
        );
    }
    tracing::info!("Post-DKG verified at height {}", updated_height);

    // Mine blocks and wait for ChainLock — required, not optional.
    // After a completed DKG cycle, the llmq_test quorum should be signing ChainLocks.
    tracing::info!("Mining blocks and waiting for ChainLock...");
    let cl_height = ctx
        .blocking(|mn| mn.mine_blocks_and_wait_for_chainlock(3, 60))
        .await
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

    client_handle.shutdown().await;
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

    // The cycle leaves the chain a few blocks short of the next one, past the
    // work block of the quorum that one mines.
    ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");
    let interval = ctx.mn_ctx.metadata.dkg_interval;
    let next_quorum_height = (ctx.mn_ctx.controller.get_block_count() / interval + 1) * interval;

    let wallet = create_dummy_wallet();
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);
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

    // Record the quorum statuses of every list the client publishes, once no
    // quorum in it waits for the list at its work block, which the client asks
    // for when the quorum arrives. The mining hook below holds back the block
    // that brings a QRInfo until then.
    let mut events = client_handle.sync_event_receiver.resubscribe();
    let mut status = client_handle.mn_status().await;
    let published = Arc::new(Mutex::new(Vec::new()));
    let newest_published = Arc::new(AtomicU32::new(0));
    let observer = tokio::spawn({
        let published = Arc::clone(&published);
        let newest_published = Arc::clone(&newest_published);
        async move {
            while let Ok(event) = events.recv().await {
                let SyncEvent::MasternodeStateUpdated {
                    height,
                    ..
                } = event
                else {
                    continue;
                };
                let pending = |s: &MnStatus| {
                    s.snapshot.list.as_ref().is_some_and(|list| {
                        list.height == height
                            && list
                                .quorums
                                .iter()
                                .any(|(_, state)| matches!(state, Some(QuorumState::Pending(_))))
                    })
                };
                let Ok(list) =
                    status.wait_for(|s| !pending(s)).await.map(|s| s.snapshot.list.clone())
                else {
                    return;
                };
                let list = list.filter(|l| l.height == height);
                if let Some(list) = list {
                    let statuses: Vec<([u8; 32], bool)> = quorums_of(&list, LLMQType::LlmqtypeTest)
                        .map(|(q, state)| {
                            let verified = matches!(state, Some(QuorumState::Verified(_)));
                            (*q.quorum_hash().as_bytes(), verified)
                        })
                        .collect();
                    published.lock().await.push((height, statuses));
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
    client_handle.shutdown().await;
    observer.abort();
    let published = std::mem::take(&mut *published.lock().await);

    let quorum_hash = quorum_hash.to_byte_array();
    let arrivals: Vec<_> = published
        .iter()
        .filter_map(|(height, statuses)| {
            let (_, status) = statuses.iter().find(|(hash, _)| *hash == quorum_hash)?;
            Some((*height, *status))
        })
        .collect();
    assert!(
        !arrivals.is_empty(),
        "the llmq_test quorum {quorum_hash:?} must reach a list the client published, got \
         {published:?}"
    );
    let unverified: Vec<_> = arrivals.iter().filter(|(_, verified)| !*verified).collect();
    assert!(
        unverified.is_empty(),
        "the llmq_test quorum {quorum_hash:?} mined after the start must be Verified in every \
         published list, got {unverified:?} (synced at {synced_height})"
    );
}

/// Every masternode reports `mnsync status` `IsSynced == true` as soon as the
/// test network finishes starting.
#[tokio::test]
async fn test_masternodes_report_synced_once_the_network_starts() {
    let Some(ctx) = MasternodeTestContext::new(false).await else {
        return;
    };
    assert!(!ctx.masternodes.is_empty(), "full masternode network should start masternodes");

    for mn in &ctx.masternodes {
        let status = mn
            .try_rpc_call("mnsync", &["status".into()])
            .unwrap_or_else(|| panic!("mnsync status failed on RPC port {}", mn.rpc_port()));
        assert_eq!(
            status.get("IsSynced").and_then(|v| v.as_bool()),
            Some(true),
            "masternode on RPC port {} should be synced right after start, got {status}",
            mn.rpc_port()
        );
    }
}

/// The owner's list once it reaches `tip`.
async fn list_at(client_handle: &ClientHandle, tip: u32) -> ListView {
    let mut status = client_handle.mn_status().await;
    let reached = status.wait_for(|s| s.snapshot.list.as_ref().is_some_and(|l| l.height >= tip));
    let reached = time::timeout(Duration::from_secs(SYNC_TIMEOUT), reached)
        .await
        .unwrap_or_else(|_| panic!("the owner's list reaches {tip}"))
        .expect("the owner runs");
    reached.snapshot.list.clone().expect("listed")
}

/// The owner's list, and what `read` returns between two status reads that see the same
/// publication: the owner republishes after each input it applies, at the same height too, so a
/// read is retried (bounded) until no publication falls inside it.
async fn bracketed<T, F: std::future::Future<Output = T>>(
    status: &watch::Receiver<MnStatus>,
    read: impl Fn() -> F,
) -> (ListView, T) {
    for _ in 0..200 {
        let before = status.borrow().snapshot.clone();
        let value = read().await;
        if Arc::ptr_eq(&before, &status.borrow().snapshot) {
            return (before.list.clone().expect("the owner keeps a list"), value);
        }
        time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the owner republished during every read");
}

/// `latest_masternode_list` and `latest_coinbase` follow the tip: the list built from the
/// owner's list at the controller's tip, and the coinbase the engine proved for it.
async fn assert_list_and_coinbase_follow_the_tip(
    client_handle: &ClientHandle,
    mn: &MasternodeTestContext,
) -> ListView {
    let tip = mn.controller.get_block_count();
    list_at(client_handle, tip).await;
    let status = client_handle.mn_status().await;
    let (view, (list, coinbase)) = bracketed(&status, || async {
        (
            client_handle.client.latest_masternode_list().await,
            client_handle.client.latest_coinbase().await,
        )
    })
    .await;
    assert_eq!(view.height, tip);
    assert_eq!(*view.block_hash.as_bytes(), mn.controller.get_best_block_hash().to_byte_array());
    let list = list.expect("a list");
    assert_eq!(list, list_view(&view).expect("the owner's list crosses"));
    assert_eq!(list.known_height, tip);
    let coinbase = coinbase.expect("a coinbase");
    let proved = view.coinbase.as_deref().expect("the owner's list has a coinbase");
    assert_eq!(coinbase, coinbase_payload(proved).expect("the coinbase crosses"));
    assert_eq!(coinbase.height, tip);
    view
}

/// `get_quorum_at_height` reads `Found` for the llmq_test quorum `quorum_hash` at the tip of
/// `view`: the commitment the owner keeps, `Verified`, with no ChainLock signature.
async fn assert_quorum_found(
    client_handle: &ClientHandle,
    view: &ListView,
    quorum_hash: QuorumHash,
) {
    let (commitment, state) = quorums_of(view, LLMQType::LlmqtypeTest)
        .find(|(q, _)| q.quorum_hash().as_bytes() == quorum_hash.as_byte_array())
        .expect("the owner's list carries the quorum");
    assert!(matches!(state, Some(QuorumState::Verified(_))), "{state:?}");
    let found = client_handle
        .client
        .get_quorum_at_height(view.height, LLMQType::LlmqtypeTest, quorum_hash)
        .await
        .expect("found");
    let expected = quorum_entry(commitment, LLMQEntryVerificationStatus::Verified, None)
        .expect("the commitment crosses");
    assert_eq!(found, expected);
}

/// On the switch, the public queries read the masternode owner's status: `get_quorum_at_height`
/// reads `Found` for a quorum mined after the start, and `latest_masternode_list` and
/// `latest_coinbase` follow the tip. A stopped client answers at once from its last status. The
/// same three hold after an empty restart, on a fresh store with no old-engine state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_public_queries_on_the_switch_and_after_an_empty_restart() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);
    let mut client_handle = create_and_start_client(&config, create_dummy_wallet()).await;
    wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    let synced = assert_list_and_coinbase_follow_the_tip(&client_handle, &ctx.mn_ctx).await;

    let quorum_hash = ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");
    let quorum_hash = QuorumHash::from_byte_array(quorum_hash.to_byte_array());
    let view = assert_list_and_coinbase_follow_the_tip(&client_handle, &ctx.mn_ctx).await;
    assert!(view.height > synced.height, "the tip moved with the cycle");
    assert_quorum_found(&client_handle, &view, quorum_hash).await;

    let status = client_handle.mn_status().await;
    client_handle.stop().await;
    let start = Instant::now();
    let stopped = client_handle
        .client
        .get_quorum_at_height(view.height, LLMQType::LlmqtypeTest, quorum_hash)
        .await;
    assert!(
        matches!(&stopped, Err(SpvError::QuorumUnavailable(m)) if m.starts_with("unavailable")),
        "{stopped:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(5), "a stopped client answers at once");
    // A stopped owner publishes nothing further: its last list is final.
    let last = status.borrow().snapshot.list.clone().expect("the owner's last list");
    let last = list_view(&last).expect("the owner's list crosses");
    assert_eq!(client_handle.client.latest_masternode_list().await, Some(last));
    client_handle.shutdown().await;

    let fresh = ctx.storage_path().join("empty-restart");
    let config = create_mn_test_config(fresh, &ctx.mn_ctx);
    let mut client_handle = create_and_start_client(&config, create_dummy_wallet()).await;
    wait_for_masternode_sync(&mut client_handle.progress_receiver, SYNC_TIMEOUT).await;
    let view = assert_list_and_coinbase_follow_the_tip(&client_handle, &ctx.mn_ctx).await;
    assert_quorum_found(&client_handle, &view, quorum_hash).await;
    ctx.mn_ctx.mine_blocks_and_wait_for_chainlock(1, 15);
    let next = assert_list_and_coinbase_follow_the_tip(&client_handle, &ctx.mn_ctx).await;
    assert_eq!(next.height, view.height + 1);
    assert_quorum_found(&client_handle, &next, quorum_hash).await;
    client_handle.shutdown().await;
}
