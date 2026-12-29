use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use dash_spv::test_utils::{Relay, TestChain};

use super::helpers::{wait_for_sync, PeerTracker};
use super::setup::{create_and_start_client, TestContext};

/// Added each way, so the handshake's round trip (about 4 s) fits legacy's 5 s handshake bound
/// and six of them (24 s) are past the 10 s request timeout floor.
const LATENCY: Duration = Duration::from_secs(2);

/// K7: a peer [`LATENCY`] away each way is kept from its first round trip to a full sync,
/// on either network.
#[tokio::test]
async fn a_slow_peer_is_kept_through_its_first_round_trip() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    let relay = Relay::start(ctx.dashd.addr, LATENCY).await;
    let mut config = ctx.client_config.clone();
    config.peers.clear();
    config.add_peer(relay.addr());
    let mut handle = create_and_start_client(&config, Arc::clone(&ctx.wallet)).await;
    wait_for_sync(&mut handle.progress_receiver, ctx.dashd.initial_height).await;
    let mut tracker = PeerTracker::default();
    tracker.update(&mut handle.network_event_receiver);
    assert_eq!(tracker.connected, 1, "the slow peer was dropped and dialled again");
    assert_eq!(tracker.peers, HashSet::from([relay.addr()]), "the slow peer is kept");
    ctx.assert_synced(&handle.client.progress().await).await;
    handle.shutdown().await;
}
