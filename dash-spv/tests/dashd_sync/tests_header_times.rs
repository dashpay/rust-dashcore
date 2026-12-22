use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dash_spv::test_utils::{DashCoreNode, DashdTestContext, TestChain};
use dash_spv::{ProgressPercentage, SyncEvent, SyncProgress, SyncState};
use tokio::time::Instant;

use super::helpers::wait_for_sync;
use super::setup::TestContext;

/// Seconds a header's time may be ahead of the clock.
const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// Mines a block on `node` as if its clock was `ahead` seconds ahead of ours. The node keeps
/// that clock, as it would drop its own block otherwise. Returns the seconds since the epoch.
fn mine_ahead(node: &DashCoreNode, ahead: u64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock before 1970").as_secs();
    node.set_mocktime(now + ahead);
    node.generate_blocks(1, &node.get_new_address_from_wallet("default"));
    now
}

/// Verify a client waits for a block more than two hours ahead of its clock without turning
/// away the peer that sent it, and syncs it by itself once the clock is there.
#[tokio::test]
async fn test_sync_goes_on_once_the_clock_is_right() {
    const WAIT: u64 = 20;
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    let mined = mine_ahead(&ctx.dashd.node, MAX_FUTURE_BLOCK_TIME + WAIT);
    let height = ctx.dashd.initial_height + 1;

    let mut client_handle = ctx.spawn_new_client().await;
    tokio::time::timeout(
        Duration::from_secs(90),
        wait_for_sync(&mut client_handle.progress_receiver, height),
    )
    .await
    .expect("the client did not go on");

    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock before 1970").as_secs();
    assert!(now >= mined + WAIT, "the block was accepted {} s early", mined + WAIT - now);
    let tip = client_handle.client.tip_header().await.expect("tip");
    assert_eq!(*tip.hash(), ctx.dashd.node.get_best_block_hash());
    client_handle.stop().await;
}

/// Verify a client with one peer whose block is a day ahead of its clock syncs with the other,
/// follows its next block, and does not report the clock.
#[tokio::test]
async fn test_one_peer_ahead_of_the_clock_does_not_hold_up_the_sync() {
    let Some(mut ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    let Some(ahead) = DashdTestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    mine_ahead(&ahead.node, 24 * 60 * 60);
    ctx.client_config.add_peer(ahead.addr);

    let mut client_handle = ctx.spawn_new_client().await;
    let mut height = ctx.dashd.initial_height;
    let started = Instant::now();
    // Only the headers, as the other managers wait for the height the first peer claims.
    let is_synced = |progress: &SyncProgress| {
        progress.headers().is_ok_and(|headers| {
            headers.state() == SyncState::Synced && headers.current_height() == height
        })
    };
    tokio::time::timeout(
        Duration::from_secs(20),
        client_handle.progress_receiver.wait_for(is_synced),
    )
    .await
    .expect("one peer holds up the headers")
    .expect("the client runs");
    let node = &ctx.dashd.node;
    // Past the wait after which a clock is reported.
    while started.elapsed() < Duration::from_secs(40) {
        tokio::time::sleep(Duration::from_secs(8)).await;
        node.generate_blocks(1, &node.get_new_address_from_wallet("default"));
        height += 1;
        tokio::time::timeout(
            Duration::from_secs(10),
            wait_for_sync(&mut client_handle.progress_receiver, height),
        )
        .await
        .expect("the client did not follow the other peer");
    }

    let tip = client_handle.client.tip_header().await.expect("tip");
    assert_eq!(*tip.hash(), node.get_best_block_hash());
    while let Ok(event) = client_handle.sync_event_receiver.try_recv() {
        assert!(!matches!(event, SyncEvent::HeadersAheadOfClock { .. }), "{event}");
    }
    client_handle.stop().await;
}
