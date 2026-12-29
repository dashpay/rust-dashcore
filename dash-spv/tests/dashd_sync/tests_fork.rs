use std::collections::HashSet;
use std::time::Duration;

use dash_spv::test_utils::{
    create_test_wallet, next_unused_receive_address, SuiteNetwork, TestChain,
};
use dash_spv::Network;
use dashcore::{Address, Amount};
use key_wallet_manager::WalletEvent;
use serde_json::json;

use super::helpers::{
    build_and_sign, count_wallet_transactions, wait_for_sync, wait_for_wallet_synced, PeerTracker,
    EMPTY_MNEMONIC,
};
use super::setup::{create_and_start_client, TestContext};
use super::sut::{PeerWait, Spawn};

/// Verify a synced client follows the network onto a longer branch that
/// replaces its last block, and that its wallet drops the coinbase it received
/// there and holds again the coin it spent there.
#[tokio::test]
async fn test_sync_follows_reorg() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    // Without mempool tracking the spend, back in dashd's mempool after the
    // reorg, is not seen again: only the chain decides what the wallet holds.
    let mut config = ctx.client_config.clone();
    config.enable_mempool_tracking = false;
    let (wallet, wallet_id) = create_test_wallet(EMPTY_MNEMONIC, Network::Regtest);
    let mut client_handle = create_and_start_client(&config, wallet.clone()).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let node = &ctx.dashd.node;
    let miner_address = node.get_new_address();
    let funding_amount = 500_000_000;
    let address = next_unused_receive_address(&wallet, &wallet_id).await;
    let funding_txid = node.send_to_address(&address, Amount::from_sat(funding_amount));
    node.generate_blocks(1, &miner_address);
    let fork_height = ctx.dashd.initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, fork_height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, fork_height).await;

    let destination = Address::dummy(Network::Regtest, 1);
    let (spend, _) =
        build_and_sign(&wallet, &wallet_id, &destination, 100_000_000).await.expect("build spend");
    client_handle.client.broadcast_transaction(&spend).await.expect("broadcast spend");
    tokio::time::timeout(Duration::from_secs(30), async {
        while !node
            .try_rpc_call("getrawmempool", &[])
            .is_some_and(|mempool| mempool.to_string().contains(&spend.txid().to_string()))
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("spend did not reach dashd's mempool");

    // The block the reorg replaces carries the spend and pays its coinbase to
    // the wallet. A coinbase cannot go back to the mempool, so no branch has it.
    let address = next_unused_receive_address(&wallet, &wallet_id).await;
    let replaced_block = node.generate_blocks(1, &address)[0];
    wait_for_sync(&mut client_handle.progress_receiver, fork_height + 1).await;
    wait_for_wallet_synced(&wallet, &wallet_id, fork_height + 1).await;
    assert_eq!(count_wallet_transactions(&wallet, &wallet_id).await, 3);
    let mut tracker = PeerTracker::default();
    tracker.update(&mut client_handle.network_event_receiver);
    assert_eq!(tracker.peers, HashSet::from([ctx.dashd.addr]));
    tracker.reset_lists();

    // Replace it with a branch of 3 blocks that leave the spend out.
    let mut events = wallet.read().await.subscribe_events();
    node.invalidate_block(&replaced_block);
    for _ in 0..3 {
        node.try_rpc_call("generateblock", &[json!(miner_address.to_string()), json!([])])
            .expect("generateblock failed");
    }
    let new_tip = fork_height + 3;

    tokio::time::timeout(
        Duration::from_secs(60),
        wait_for_sync(&mut client_handle.progress_receiver, new_tip),
    )
    .await
    .expect("client did not follow the reorg");
    wait_for_wallet_synced(&wallet, &wallet_id, new_tip).await;
    let tip = client_handle.client.tip_header().await.expect("tip");
    assert_eq!(tip.height(), new_tip);
    assert_eq!(*tip.hash(), node.get_best_block_hash());

    // The header chain follows the fork in place: the client never restarts, so its
    // peer is neither dropped nor announced again.
    tracker.update(&mut client_handle.network_event_receiver);
    assert_eq!(tracker.connected, 0, "the peer was announced again");
    assert!(!tracker.emptied, "following the fork announced zero peers");
    assert!(client_handle.client.is_running(), "following the fork stopped the client");
    assert_eq!(tracker.peers, HashSet::from([ctx.dashd.addr]));

    let balance = wallet.read().await.get_wallet_balance(&wallet_id).unwrap();
    assert_eq!(balance.total(), funding_amount, "only the funding coin is left, unspent");
    assert_eq!(balance.confirmed(), funding_amount);
    assert_eq!(count_wallet_transactions(&wallet, &wallet_id).await, 1);

    let funding_outpoint = spend
        .input
        .iter()
        .map(|input| input.previous_output)
        .find(|outpoint| outpoint.txid == funding_txid)
        .expect("the spend takes the funding output");
    let mut truncations = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WalletEvent::ChainTruncated {
            height,
            txids,
            restored_outpoints,
            ..
        } = event
        {
            truncations.push((
                height,
                txids.len(),
                txids.contains(&spend.txid()),
                restored_outpoints,
            ));
        }
    }
    assert_eq!(
        truncations,
        vec![(fork_height, 2, true, vec![funding_outpoint])],
        "the persister is told what to drop and what to restore"
    );

    // Once `stop` returns nothing holds the storage, so a new client can open it.
    client_handle.stop().await;
    tracker.update(&mut client_handle.network_event_receiver);
    assert!(tracker.peers.is_empty(), "peers still tracked after stop: {:?}", tracker.peers);
    assert_eq!(tracker.listed, Some(HashSet::new()));
    client_handle.shutdown().await;
    let reopened = crate::Net::client(config, wallet, vec![])
        .await
        .expect("the storage must be released once stop returns");
    reopened.shutdown().await.expect("client shutdown failed");
}

/// Verify a client restarted on a tip the network replaced while it was stopped
/// follows the network. The chain is longer than one `headers` response, so a
/// peer that does not know the stored tip answers with headers the client stores.
#[tokio::test]
async fn test_restart_follows_reorg_while_stopped() {
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("FetchAll client");
    client.wait_synced(ctx.dashd.initial_height).await;
    client.stop_checked().await;

    let node = &ctx.dashd.node;
    node.invalidate_block(&node.get_best_block_hash());
    node.generate_blocks(2, &node.get_new_address_from_wallet("default"));
    let new_tip = ctx.dashd.initial_height + 1;

    let mut client = ctx.spawn(Spawn::ctx()).await.expect("FetchAll client");
    // It scans every stored filter again, so it gets the time of a whole sync.
    client.wait_synced(new_tip).await;
    assert_eq!(client.best_block_hash().await, node.get_best_block_hash());
    client.shutdown().await;
}

/// Verify a synced client follows a reorg the peer announces with `inv`, which it does
/// for a branch of more than 8 blocks. The client asks for headers from its tip, so its
/// locator must reach the fork point even though the tip moved since the sync started.
#[tokio::test]
async fn test_sync_follows_reorg_announced_by_inv() {
    let Some(ctx) = TestContext::new(TestChain::Full).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("FetchAll client");
    client.wait_synced(ctx.dashd.initial_height).await;

    // Build the branch offline and set it aside, so the client hears of it only
    // when the whole branch becomes active at once.
    let node = &ctx.dashd.node;
    node.set_network_active(false);
    assert!(
        client.wait_peer(PeerWait::Disconnected(None), Duration::from_secs(30)).await,
        "the client did not disconnect"
    );
    let replaced_tip = node.get_best_block_hash();
    node.invalidate_block(&replaced_tip);
    let branch = node.generate_blocks(10, &node.get_new_address_from_wallet("default"));
    node.invalidate_block(&branch[0]);
    node.reconsider_block(&replaced_tip);
    node.set_network_active(true);
    assert!(
        client.wait_peer(PeerWait::Connected, Duration::from_secs(30)).await,
        "the client did not reconnect"
    );

    node.reconsider_block(&branch[0]);
    let new_tip = ctx.dashd.initial_height + 9;
    tokio::time::timeout(Duration::from_secs(60), client.wait_synced(new_tip))
        .await
        .expect("client did not follow the reorg announced by inv");
    assert_eq!(client.best_block_hash().await, node.get_best_block_hash());
    client.shutdown().await;
}
