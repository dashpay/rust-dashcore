use dashcore::{Address, Amount, Network, OutPoint};
use key_wallet::ChildIndex;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

use super::helpers::{
    build_and_sign, coins_owned_by_records, owned_outputs, wait_for_mempool_tx, wait_for_sync,
    wait_for_wallet_synced, EMPTY_MNEMONIC, SECONDARY_MNEMONIC,
};
use super::setup::{create_and_start_client, TestContext};
use super::sut::{Spawn, SpvUnderTest};
use dash_spv::test_utils::{create_test_wallet, TestChain};
use dashcore::PublicKey;
use key_wallet::account::ManagedAccountTrait;
use key_wallet::bip32::{ChildNumber, ExtendedPrivKey};
use key_wallet::managed_account::address_pool::DEFAULT_EXTERNAL_GAP_LIMIT;
use key_wallet::mnemonic::Mnemonic;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::coin_selection::SelectionStrategy;
use key_wallet::wallet::managed_wallet_info::fee::FeeRate;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::ManagedWalletInfo;
use key_wallet::ManagedAccountType;
use key_wallet_manager::{WalletEvent, WalletManager};
use std::collections::BTreeSet;

/// Verify incremental sync works by generating blocks after initial sync.
///
/// Generates a single block (with a wallet transaction) and then a batch of blocks,
/// verifying wallet balance updates and height progression at each step.
#[tokio::test]
async fn test_sync_then_generate_blocks() {
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    tracing::info!("Starting initial sync");
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("client");
    client.wait_synced(ctx.dashd.initial_height).await;

    let initial_balance = client.balance().await.spendable;
    let initial_tx_count = client.transaction_count().await;
    tracing::info!(
        "Initial state: height={}, balance={}, tx_count={}",
        ctx.dashd.initial_height,
        initial_balance,
        initial_tx_count
    );

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");

    // Generate a single block containing a wallet transaction
    let receive_address = client.receive_address().await;
    let send_amount = Amount::from_sat(100_000_000);
    let txid = ctx.dashd.node.send_to_address(&receive_address, send_amount);
    tracing::info!("Sent {} to SPV wallet, txid: {}", send_amount, txid);

    ctx.dashd.node.generate_blocks(1, &miner_address);
    let height_after_one = ctx.dashd.initial_height + 1;
    client.wait_synced(height_after_one).await;

    // Verify the transaction was detected and balance reflects fees
    assert!(client.has_transaction(&txid).await, "SPV wallet should contain transaction {}", txid);
    let balance_after_tx = client.balance().await.spendable;
    assert!(
        balance_after_tx < initial_balance,
        "Balance should decrease by fees: initial={}, after_tx={}",
        initial_balance,
        balance_after_tx
    );
    let fees = initial_balance - balance_after_tx;
    assert!(fees < 1_000_000, "Fees ({}) should be reasonable", fees);

    // Generate a batch of blocks and verify sync reaches the expected height
    ctx.dashd.node.generate_blocks(5, &miner_address);
    let expected_final_height = ctx.dashd.initial_height + 6;
    client.wait_synced(expected_final_height).await;

    let stopped = client.stop().await;
    let final_height = stopped.progress.headers;
    let final_tx_count = stopped.transaction_count;

    assert_eq!(final_height, expected_final_height, "Header height mismatch");
    assert!(
        final_tx_count > initial_tx_count,
        "Transaction count should have increased: {} -> {}",
        initial_tx_count,
        final_tx_count
    );
    tracing::info!(
        "Incremental sync complete: height {} -> {}, tx_count {} -> {}",
        ctx.dashd.initial_height,
        final_height,
        initial_tx_count,
        final_tx_count
    );
}

/// Verify that multiple transactions sent in quick succession and mined in a single block
/// are all detected by the SPV client.
#[tokio::test]
async fn test_multiple_transactions_in_single_block() {
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    // Initial sync to chain tip
    tracing::info!("Starting initial sync");
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("client");
    client.wait_synced(ctx.dashd.initial_height).await;

    let baseline_tx_count = client.transaction_count().await;
    let baseline_balance = client.balance().await.spendable;
    tracing::info!("Baseline: tx_count={}, balance={}", baseline_tx_count, baseline_balance);

    // Send 3 transactions of different amounts to the SPV wallet
    let receive_address = client.receive_address().await;
    let amounts =
        [Amount::from_sat(50_000_000), Amount::from_sat(75_000_000), Amount::from_sat(120_000_000)];
    let mut txids = Vec::new();
    for amount in &amounts {
        let txid = ctx.dashd.node.send_to_address(&receive_address, *amount);
        tracing::info!("Sent {} to SPV wallet, txid: {}", amount, txid);
        txids.push(txid);
    }

    // Mine a single block to confirm all 3
    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let expected_height = ctx.dashd.initial_height + 1;

    // Wait for SPV to sync the new block
    client.wait_synced(expected_height).await;

    // Verify all 3 transactions are in the wallet
    let final_tx_count = client.transaction_count().await;
    let final_balance = client.balance().await.spendable;

    assert_eq!(
        final_tx_count,
        baseline_tx_count + 3,
        "Expected 3 new transactions, got {}",
        final_tx_count - baseline_tx_count
    );

    // Since dashd and SPV share the same wallet, sends are internal transfers.
    // The only balance change is the transaction fees deducted by dashd.
    assert!(
        final_balance < baseline_balance,
        "Balance should decrease by fees for internal transfers"
    );
    let fees_paid = baseline_balance - final_balance;
    assert!(fees_paid < 1_000_000, "Total fees ({}) should be reasonable", fees_paid);

    for txid in &txids {
        assert!(client.has_transaction(txid).await, "Wallet should contain transaction {}", txid);
    }

    tracing::info!(
        "All 3 transactions found: tx_count {} -> {}, balance {} -> {} (fees={})",
        baseline_tx_count,
        final_tx_count,
        baseline_balance,
        final_balance,
        fees_paid
    );
    client.shutdown().await;
}

/// Verify that transactions sent one per block over several blocks are each detected
/// incrementally by the SPV client.
#[tokio::test]
async fn test_multiple_transactions_across_blocks() {
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    // Initial sync to chain tip
    tracing::info!("Starting initial sync");
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("client");
    client.wait_synced(ctx.dashd.initial_height).await;

    let baseline_tx_count = client.transaction_count().await;
    let baseline_balance = client.balance().await.spendable;
    tracing::info!("Baseline: tx_count={}, balance={}", baseline_tx_count, baseline_balance);

    // Send 1 tx per block, 3 iterations
    let amounts =
        [Amount::from_sat(30_000_000), Amount::from_sat(60_000_000), Amount::from_sat(90_000_000)];
    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    let mut current_height = ctx.dashd.initial_height;
    let mut txids = Vec::new();

    for (i, amount) in amounts.iter().enumerate() {
        let receive_address = client.receive_address().await;
        let txid = ctx.dashd.node.send_to_address(&receive_address, *amount);
        tracing::info!("Iteration {}: sent {} to SPV wallet, txid: {}", i, amount, txid);
        txids.push(txid);

        ctx.dashd.node.generate_blocks(1, &miner_address);
        current_height += 1;

        client.wait_synced(current_height).await;

        let tx_count = client.transaction_count().await;
        assert_eq!(
            tx_count,
            baseline_tx_count + i + 1,
            "After iteration {}, expected {} transactions, got {}",
            i,
            baseline_tx_count + i + 1,
            tx_count
        );
        tracing::info!("Iteration {}: tx_count={}", i, tx_count);
    }

    // Final verification
    let final_balance = client.balance().await.spendable;

    // Internal transfers: only fees are deducted
    assert!(
        final_balance < baseline_balance,
        "Balance should decrease by fees for internal transfers"
    );
    let fees_paid = baseline_balance - final_balance;
    assert!(fees_paid < 1_000_000, "Total fees ({}) should be reasonable", fees_paid);

    for txid in &txids {
        assert!(client.has_transaction(txid).await, "Wallet should contain transaction {}", txid);
    }

    tracing::info!(
        "All iterations complete: tx_count {} -> {}, balance {} -> {} (fees={})",
        baseline_tx_count,
        baseline_tx_count + amounts.len(),
        baseline_balance,
        final_balance,
        fees_paid
    );
    client.shutdown().await;
}

const MEMPOOL_TIMEOUT: Duration = Duration::from_secs(30);

/// Derive the first `count` BIP44 external addresses of `mnemonic` directly,
/// independently of any wallet state, so a test can pay addresses far beyond
/// the pre-generated pool window.
fn derive_external_addresses(mnemonic: &str, count: u32) -> Vec<Address> {
    let mnemonic = Mnemonic::from_phrase(mnemonic).expect("mnemonic");
    let seed = mnemonic.to_seed("");
    let master = ExtendedPrivKey::new_master(Network::Regtest, &seed[..]).expect("master key");
    let chain = [
        ChildNumber::Hardened(ChildIndex::new_const(44)),
        ChildNumber::Hardened(ChildIndex::new_const(1)),
        ChildNumber::Hardened(ChildIndex::ZERO),
        ChildNumber::Normal(ChildIndex::ZERO),
    ];
    (0..count)
        .map(|index| {
            let mut path = chain.to_vec();
            path.push(ChildNumber::Normal(ChildIndex::new(index).expect("index")));
            let xprv = master.derive_priv(&path).expect("derive");
            let pk = PublicKey::new(xprv.private_key.public_key());
            Address::p2pkh(&pk, Network::Regtest)
        })
        .collect()
}

/// A single transaction paying a run of consecutive fresh addresses reaching
/// far beyond the gap window (the shape of a CreateDenominations burst),
/// mined before the client ever starts. A sync from scratch must recognize
/// every output: the block is scanned to fixpoint against the extending
/// pool, so outputs past the initial look-ahead are still credited.
#[tokio::test]
async fn test_burst_payment_beyond_gap_window_synced_from_scratch() {
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let burst = DEFAULT_EXTERNAL_GAP_LIMIT + 21;
    let addresses = derive_external_addresses(EMPTY_MNEMONIC, burst);
    let per_output = Amount::from_sat(100_000);
    let payments: Vec<(Address, Amount)> =
        addresses.into_iter().map(|address| (address, per_output)).collect();
    let burst_txid = ctx.dashd.node.send_many(&payments);

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let funded_height = ctx.dashd.initial_height + 1;

    // Only now create the wallet and start the client, so discovery has to
    // climb the whole burst during the historical scan.
    let mut client = ctx.spawn(Spawn::mnemonic(EMPTY_MNEMONIC)).await.expect("client");
    client.wait_synced(funded_height).await;
    client.wait_wallet_synced(funded_height).await;

    assert_eq!(client.transaction_count().await, 1, "burst tx {} must be discovered", burst_txid);
    assert_eq!(
        client.balance().await.spendable,
        burst as u64 * per_output.to_sat(),
        "every burst output must be credited, not only those inside the initial gap window"
    );

    client.shutdown().await;
}

/// One transaction pays a receive address inside the gap window (NEAR) and one
/// past every window the wallet has yet (PAST). The next block pays an address
/// (MOVER) only NEAR's extension reaches, and that payment moves the window
/// over PAST. Both blocks are mined before the client starts, so they sit in
/// one filter processing batch: the scan derives PAST's script while
/// processing MOVER's block, re-tests the uncommitted batch, and re-applies
/// the first block.
/// key-wallet must then re-emit the first transaction's record, grown by
/// PAST's output, under `BlockProcessed.updated` (dashpay/rust-dashcore#714),
/// so a consumer storing the event stream owns every coin the wallet holds.
///
/// A batch that has already committed is never re-tested, so an output
/// revealed only after that is not found at all; this test does not cover it.
/// Regtest has no ChainLocks either, so neither does it cover a block the
/// wallet recorded as chainlocked; key-wallet's unit tests cover that case.
#[tokio::test]
async fn test_rescan_re_emits_a_record_grown_past_its_first_window() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
    let (near, mover, past) = (5, gap, 2 * gap - 5);
    let addresses = derive_external_addresses(EMPTY_MNEMONIC, past as u32 + 1);
    let (near_amount, past_amount, mover_amount) = (50_000_000, 25_000_000, 12_500_000);
    let near_and_past = ctx.dashd.node.send_many(&[
        (addresses[near].clone(), Amount::from_sat(near_amount)),
        (addresses[past].clone(), Amount::from_sat(past_amount)),
    ]);
    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(1, &miner_address);
    ctx.dashd.node.send_to_address(&addresses[mover], Amount::from_sat(mover_amount));
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let tip = ctx.dashd.initial_height + 2;

    let (wallet, wallet_id) = create_test_wallet(EMPTY_MNEMONIC, Network::Regtest);
    let mut events = wallet.write().await.take_persistence_receiver().expect("first consumer");
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, tip).await;
    wait_for_wallet_synced(&wallet, &wallet_id, tip).await;
    client_handle.stop().await;

    let wallet_read = wallet.read().await;
    let info = wallet_read.get_wallet_info(&wallet_id).expect("wallet info");
    assert_eq!(info.balance().spendable(), near_amount + past_amount + mover_amount);

    let mut first_sightings = Vec::new();
    let mut corrections = Vec::new();
    while let Ok(event) = events.try_recv() {
        match event {
            WalletEvent::TransactionDetected {
                record,
                ..
            } => first_sightings.push(*record),
            WalletEvent::BlockProcessed {
                inserted,
                updated,
                ..
            } => {
                first_sightings.extend(inserted);
                corrections.extend(updated);
            }
            _ => {}
        }
    }
    let first = first_sightings
        .iter()
        .find(|r| r.txid == near_and_past)
        .expect("the NEAR/PAST transaction is recorded");
    let past_vout = first
        .transaction
        .output
        .iter()
        .position(|o| o.script_pubkey == addresses[past].script_pubkey())
        .expect("the transaction pays PAST");
    let past_coin = OutPoint::new(near_and_past, past_vout as u32);
    assert!(
        !owned_outputs(first).any(|o| o == past_coin),
        "PAST is outside the first window, so its first sighting cannot own it"
    );
    assert!(
        corrections
            .iter()
            .any(|r| r.txid == near_and_past && owned_outputs(r).any(|o| o == past_coin)),
        "the rescan re-emits the record owning PAST"
    );

    let held: BTreeSet<OutPoint> = info.utxos().into_iter().map(|u| u.outpoint).collect();
    let mut stored = first_sightings;
    stored.extend(corrections);
    assert_eq!(coins_owned_by_records(&stored), held);
    client_handle.shutdown().await;
}

async fn reserve_first_address(mnemonic: &str) -> Address {
    let (temp_mgr, temp_id) = create_test_wallet(mnemonic, Network::Regtest);

    let reader = temp_mgr.read().await;
    let info = reader.get_wallet_info(&temp_id).expect("wallet info");
    let account =
        info.accounts().standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44 account 0");

    let ManagedAccountType::Standard {
        external_addresses,
        ..
    } = &account.managed_account_type()
    else {
        panic!("not a Standard account");
    };

    external_addresses.unused_addresses().into_iter().next().expect("unused address")
}

/// Build, sign and broadcast a tx via `TransactionBuilder`, then re-spend
/// the resulting mempool change UTXO before its parent confirms.
#[tokio::test]
async fn test_spend_change_balance() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let (wallet, wallet_id) = create_test_wallet(EMPTY_MNEMONIC, Network::Regtest);
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let receive_address = reserve_first_address(EMPTY_MNEMONIC).await;
    let funding_amount = Amount::from_sat(500_000_000);
    ctx.dashd.node.send_to_address(&receive_address, funding_amount);

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let funded_height = ctx.dashd.initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, funded_height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, funded_height).await;
    // Drop the funding transaction's mempool event.
    client_handle.wallet_event_receiver = client_handle.wallet_event_receiver.resubscribe();

    let dest_a = Address::dummy(Network::Regtest, 1);
    let (tx_a, _) =
        build_and_sign(&wallet, &wallet_id, &dest_a, 100_000_000).await.expect("build tx_a");

    client_handle.client.broadcast_transaction(&tx_a).await.expect("broadcast tx_a");
    wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect tx_a");

    // The wallet's only UTXO now is the mempool change from tx_a, so a
    // successful build proves coin selection used it.
    let dest_b = Address::dummy(Network::Regtest, 2);
    let (tx_b, _) = build_and_sign(&wallet, &wallet_id, &dest_b, 50_000_000)
        .await
        .expect("spend mempool change");
    assert!(
        tx_b.input.iter().any(|i| i.previous_output.txid == tx_a.txid()),
        "tx_b must spend tx_a's mempool change UTXO",
    );

    client_handle.client.broadcast_transaction(&tx_b).await.expect("broadcast tx_b");
    wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect tx_b");

    client_handle.shutdown().await;
}

/// Two transactions built from the same wallet before either is broadcast must
/// not select the same UTXO. The first build reserves its inputs so the second
/// build's coin selection skips them, preventing a double-spend the network
/// would reject. Without the reservation both builds pick the same UTXO and the
/// `tx_a`/`tx_b` inputs overlap, so the disjoint-input assertion below fails.
///
/// The two builds run sequentially: this guards that the first build's
/// reservation outlives its wallet lock and is observed by the second build,
/// not that the two builds are scheduled concurrently.
#[tokio::test]
async fn test_concurrent_builds_do_not_double_spend() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let (wallet, wallet_id) = create_test_wallet(EMPTY_MNEMONIC, Network::Regtest);
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    // Fund the wallet with two separate, equal UTXOs at the same receive
    // address. Either one alone covers a single send, so naive coin selection
    // would pick the same UTXO for both builds.
    let receive_address = reserve_first_address(EMPTY_MNEMONIC).await;
    let utxo_amount = Amount::from_sat(200_000_000);
    ctx.dashd.node.send_to_address(&receive_address, utxo_amount);
    ctx.dashd.node.send_to_address(&receive_address, utxo_amount);

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(1, &miner_address);
    let funded_height = ctx.dashd.initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, funded_height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, funded_height).await;
    // Drop the funding transactions' mempool events.
    client_handle.wallet_event_receiver = client_handle.wallet_event_receiver.resubscribe();

    // Build both transactions before broadcasting either, so neither spend has
    // been processed back into the wallet when the second build selects inputs.
    let dest_a = Address::dummy(Network::Regtest, 1);
    let dest_b = Address::dummy(Network::Regtest, 2);
    let (tx_a, _) =
        build_and_sign(&wallet, &wallet_id, &dest_a, 50_000_000).await.expect("build tx_a");
    let (tx_b, _) =
        build_and_sign(&wallet, &wallet_id, &dest_b, 50_000_000).await.expect("build tx_b");

    let inputs_a: HashSet<_> = tx_a.input.iter().map(|i| i.previous_output).collect();
    let overlap = tx_b.input.iter().any(|i| inputs_a.contains(&i.previous_output));
    assert!(!overlap, "tx_a and tx_b must not share an input (double-spend)");

    // Both broadcasts succeed and both transactions reach the mempool: a
    // double-spend would have the second rejected by the network.
    client_handle.client.broadcast_transaction(&tx_a).await.expect("broadcast tx_a");
    let detected_a = wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect tx_a");
    assert_eq!(detected_a, tx_a.txid());
    client_handle.client.broadcast_transaction(&tx_b).await.expect("broadcast tx_b");
    let detected_b = wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect tx_b");
    assert_eq!(detected_b, tx_b.txid());

    client_handle.shutdown().await;
}

/// Spend an incoming mempool UTXO (we own the output, none of the inputs)
/// before it confirms.
#[tokio::test]
async fn test_spend_incoming_balance() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    let (wallet, wallet_id) = create_test_wallet(SECONDARY_MNEMONIC, Network::Regtest);
    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let receive_address = reserve_first_address(SECONDARY_MNEMONIC).await;
    let incoming_amount = Amount::from_sat(300_000_000);
    let incoming_txid = ctx.dashd.node.send_to_address(&receive_address, incoming_amount);

    wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect incoming");

    let dest = Address::dummy(Network::Regtest, 3);
    let (tx, _) = build_and_sign(&wallet, &wallet_id, &dest, 150_000_000)
        .await
        .expect("spend unconfirmed incoming");
    assert!(
        tx.input.iter().any(|i| i.previous_output.txid == incoming_txid),
        "spend must reference the unconfirmed incoming txid",
    );

    client_handle.client.broadcast_transaction(&tx).await.expect("broadcast spend");
    wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("detect spend");

    client_handle.shutdown().await;
}

/// Drain every UTXO of one account into another account of the same wallet.
///
/// Funds a BIP32 account with 3 UTXOs, then drains it into a BIP44 receive address with
/// `SelectionStrategy::All` (spend every UTXO; single output = total - fee, no change)
#[tokio::test]
async fn test_drain_account_into_another() {
    out_under_rdashd!();
    let Some(ctx) = TestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }

    const FUNDING: u64 = 50_000_000;
    const FEE: u64 = 488;

    // Fresh wallet with a BIP32 account 0 (drain source) and a BIP44 account 0 (destination).
    // The default test options only create the BIP44 account.
    let (wallet, wallet_id) = {
        let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
        let id = manager
            .create_wallet_from_mnemonic(
                EMPTY_MNEMONIC,
                0,
                WalletAccountCreationOptions::SpecificAccounts(
                    BTreeSet::from([ChildIndex::ZERO]), // BIP44 account 0
                    BTreeSet::from([ChildIndex::ZERO]), // BIP32 account 0
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    None,
                ),
            )
            .expect("create wallet with bip32 + bip44 accounts");
        (Arc::new(RwLock::new(manager)), id)
    };

    let mut client_handle = create_and_start_client(&ctx.client_config, Arc::clone(&wallet)).await;
    wait_for_sync(&mut client_handle.progress_receiver, ctx.dashd.initial_height).await;

    let (fund_addresses, dest) = {
        let mut lock = wallet.write().await;
        let (w, info) = lock.get_wallet_and_info_mut(&wallet_id).expect("wallet");
        let fund: Vec<Address> = (0..3)
            .map(|_| {
                info.next_receive_address(w, ChildIndex::ZERO, AccountTypePreference::BIP32, true)
                    .unwrap()
            })
            .collect();
        let dest = info
            .next_receive_address(w, ChildIndex::ZERO, AccountTypePreference::BIP44, true)
            .unwrap();
        (fund, dest)
    };

    let miner = ctx.dashd.node.get_new_address_from_wallet("default");
    for address in &fund_addresses {
        ctx.dashd.node.send_to_address(address, Amount::from_sat(FUNDING));
    }
    ctx.dashd.node.generate_blocks(1, &miner);

    let funded_height = ctx.dashd.initial_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, funded_height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, funded_height).await;
    // Drop the funding transactions' mempool events.
    client_handle.wallet_event_receiver = client_handle.wallet_event_receiver.resubscribe();

    // Drain the BIP32 account into the BIP44 destination (amount ignored under `All`).
    let (tx, _) = {
        let mut lock = wallet.write().await;

        let (w, info) = lock.get_wallet_and_info_mut(&wallet_id).expect("wallet");
        info.build_and_sign_transaction(
            w,
            &[AccountTypePreference::BIP32],
            ChildIndex::ZERO,
            vec![(dest.as_unchecked().clone(), 0)],
            FeeRate::normal(),
            SelectionStrategy::All,
        )
        .await
        .expect("drain")
    };

    client_handle.client.broadcast_transaction(&tx).await.expect("broadcast");
    wait_for_mempool_tx(&mut client_handle.wallet_event_receiver, MEMPOOL_TIMEOUT)
        .await
        .expect("mempool");
    ctx.dashd.node.generate_blocks(1, &miner);

    let drained_height = funded_height + 1;
    wait_for_sync(&mut client_handle.progress_receiver, drained_height).await;
    wait_for_wallet_synced(&wallet, &wallet_id, drained_height).await;

    // Final state: BIP32 emptied, BIP44 holds the single drained UTXO.
    let reader = wallet.read().await;
    let info = reader.get_wallet_info(&wallet_id).expect("wallet");
    let balance = |pref| info.account_balance(pref, ChildIndex::ZERO).unwrap().total();
    let utxos = |pref| info.funds_account(pref, ChildIndex::ZERO).unwrap().utxos.len();

    assert_eq!(balance(AccountTypePreference::BIP32), 0);
    assert_eq!(utxos(AccountTypePreference::BIP32), 0);
    assert_eq!(balance(AccountTypePreference::BIP44), FUNDING * 3 - FEE);
    assert_eq!(utxos(AccountTypePreference::BIP44), 1);

    client_handle.shutdown().await;
}

const COINBASE_MATURITY: u64 = 100;

async fn mining_context() -> Option<TestContext> {
    let ctx = TestContext::new(TestChain::Minimal).await?;
    if !ctx.dashd.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return None;
    }
    Some(ctx)
}

/// Mine a coinbase to the wallet and bury it under `COINBASE_MATURITY` blocks
/// paid to the separate mining wallet. Returns the balance before the coinbase
/// and the immature balance carrying it.
async fn bury_wallet_coinbase(ctx: &TestContext, client: &mut dyn SpvUnderTest) -> (u64, u64) {
    let baseline = client.balance().await;

    let reward_address = client.receive_address().await;
    ctx.dashd.node.generate_blocks(1, &reward_address);
    let reward_height = ctx.dashd.initial_height + 1;
    client.wait_synced(reward_height).await;

    let immature = client.balance().await.immature;
    assert!(
        immature > baseline.immature,
        "coinbase should be immature at its own height: {} -> {}",
        baseline.immature,
        immature
    );

    let miner_address = ctx.dashd.node.get_new_address_from_wallet("default");
    ctx.dashd.node.generate_blocks(COINBASE_MATURITY, &miner_address);
    let mature_height = reward_height + COINBASE_MATURITY as u32;
    client.wait_synced(mature_height).await;
    client.wait_wallet_synced(mature_height).await;

    (baseline.spendable, immature)
}

/// A coinbase must mature once it is `COINBASE_MATURITY` blocks deep, even when
/// none of those blocks touches the wallet (dashpay/rust-dashcore#995).
#[tokio::test]
async fn test_coinbase_matures_without_later_wallet_activity() {
    let Some(ctx) = mining_context().await else {
        return;
    };
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("client");
    client.wait_synced(ctx.dashd.initial_height).await;

    let (spendable_before, immature) = bury_wallet_coinbase(&ctx, &mut *client).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while client.balance().await.immature != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let balance = client.balance().await;
    client.stop().await;

    assert_eq!(balance.immature, 0, "buried coinbase is still immature");
    assert_eq!(balance.spendable, spendable_before + immature, "matured coinbase is unspendable");
}

/// The control: the same chain, plus a later block paying the wallet. It is the
/// workaround reported in dashpay/rust-dashcore#995, and the only difference
/// from the test above.
#[tokio::test]
async fn test_coinbase_matures_when_a_later_block_touches_the_wallet() {
    let Some(ctx) = mining_context().await else {
        return;
    };
    let mut client = ctx.spawn(Spawn::ctx()).await.expect("client");
    client.wait_synced(ctx.dashd.initial_height).await;

    let (spendable_before, immature) = bury_wallet_coinbase(&ctx, &mut *client).await;

    let address = client.receive_address().await;
    ctx.dashd.node.generate_blocks(1, &address);
    let height = ctx.dashd.initial_height + COINBASE_MATURITY as u32 + 2;
    client.wait_synced(height).await;
    client.wait_wallet_synced(height).await;

    let balance = client.balance().await;
    client.stop().await;

    assert!(balance.immature > 0, "the newest coinbase is immature");
    assert_eq!(balance.spendable, spendable_before + immature, "matured coinbase is unspendable");
}
