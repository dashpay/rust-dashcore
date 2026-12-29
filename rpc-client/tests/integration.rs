//! # rust-dashcore-rpc integration test
//!
//! Makes the calls of [`suite`] on the dashd nodes of setup-dashd.

mod suite;

use std::iter;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::UNIX_EPOCH;

use dashcore_rpc::dashcore::ProTxHash;
use dashcore_rpc::test_utils::{DashCoreNode, DashdTestContext, MasternodeTestContext, TestChain};
use dashcore_rpc::{Client, RpcApi};
use suite::*;

const FAUCET_WALLET_NAME: &str = "wallet";

#[tokio::test]
async fn wallet_node_endpoints() {
    let Some(ctx) = DashdTestContext::new(TestChain::Minimal).await else {
        return;
    };
    if !ctx.supports_mining {
        eprintln!("Skipping test (dashd RPC miner not available)");
        return;
    }
    ctx.node.ensure_wallet(TEST_WALLET_NAME);

    let faucet_client = ctx.node.rpc_client_for_wallet(FAUCET_WALLET_NAME);
    let wallet_client = ctx.node.rpc_client_for_wallet(TEST_WALLET_NAME);
    test_get_network_info(&wallet_client);

    let test_wallet_address =
        wallet_client.get_new_address(None).unwrap().require_network(NET).unwrap();
    faucet_client
        .send_to_address(
            &test_wallet_address,
            btc(100.0),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    faucet_client.generate_to_address(8, &test_wallet_address).unwrap();

    test_wallet_node_endpoints(&wallet_client, &ctx.node);
}

#[tokio::test]
async fn evo_node_endpoints() {
    let Some(mut ctx) = MasternodeTestContext::new(false).await else {
        return;
    };
    let wallet_client = ctx.controller.rpc_client_for_wallet(&ctx.metadata.controller.wallet);
    let pending = wallet_client.get_raw_mempool().unwrap();
    assert!(pending.is_empty(), "setup left transactions for the first block: {pending:?}");
    assert_eq!(
        ctx.mine_blocks_and_wait_for_chainlock(1, 15),
        Some(ctx.expected_height + 1),
        "masternodes must sign the first block after setup"
    );
    let service_block = ctx.controller.get_block_hash(ctx.metadata.chain_height + 1);
    let tip = ctx.controller.get_best_block_hash();
    let service_time = wallet_client.get_block_header(&service_block).unwrap().time;
    let tip_time = wallet_client.get_block_header(&tip).unwrap().time;
    assert!(
        u64::from(service_time) <= UNIX_EPOCH.elapsed().unwrap().as_secs(),
        "mining service updates must not advance the peer clocks by another InstantSend wait"
    );
    assert!(
        tip_time >= service_time + 600,
        "service updates must be old enough to sign even when read from disk"
    );
    let evo_client = ctx.masternodes[0].rpc_client_for_wallet("");
    test_get_network_info(&evo_client);

    let pro_tx_hash = ProTxHash::from_str(&ctx.metadata.masternodes[0].pro_tx_hash).unwrap();
    test_evo_node_endpoints(&evo_client, pro_tx_hash);

    let datadirs: Vec<PathBuf> = iter::once(&ctx.controller)
        .chain(&ctx.masternodes)
        .map(|node| node.datadir().to_path_buf())
        .collect();
    drop(ctx);
    for datadir in datadirs {
        assert!(!datadir.exists(), "{} was not removed", datadir.display());
    }
}
fn test_wallet_node_endpoints(wallet_client: &Client, node: &DashCoreNode) {
    test_get_mining_info(wallet_client);
    test_get_blockchain_info(wallet_client);
    test_get_new_address(wallet_client);
    test_dump_private_key(wallet_client);
    // TODO: fix - looks like there's a consensus delay when things are running on network of three nodes.
    // test_get_balance_generate_to_address(wallet_client);
    test_get_balances_generate_to_address(wallet_client);
    test_get_best_block_hash(wallet_client);
    // SKIP test_get_best_chain_lock(wallet_client);
    test_get_block_count(wallet_client);
    test_get_block_hash(wallet_client);
    // TODO(dashcore): - fails to parse block
    // test_get_block(wallet_client);
    // SKIP test_get_block_header_get_block_header_info(wallet_client);
    // SKIP test_get_block_stats(wallet_client);
    test_get_address_info(wallet_client);
    test_set_label(wallet_client);
    test_send_to_address(wallet_client);
    test_get_received_by_address(wallet_client);
    test_list_unspent(wallet_client);
    test_get_difficulty(wallet_client);
    test_get_connection_count(wallet_client);
    test_get_raw_change_address(wallet_client);
    test_get_raw_transaction(wallet_client);
    test_get_raw_mempool(wallet_client);
    test_list_transactions(wallet_client);
    test_list_since_block(wallet_client);
    test_get_tx_out(wallet_client);
    // TODO: fix - fails because of a consensus delay when calling `generate_to_address` inside
    // test_get_tx_out_proof(wallet_client);
    test_get_mempool_entry(wallet_client);
    test_lock_unspent_unlock_unspent(wallet_client);
    // TODO: fix
    // test_get_block_filter(wallet_client);
    test_invalidate_block_reconsider_block(wallet_client);
    test_key_pool_refill(wallet_client);
    // SKIP test_sign_raw_transaction_with_send_raw_transaction(wallet_client);
    // SKIP test_create_raw_transaction(wallet_client);
    // SKIP test_fund_raw_transaction(wallet_client);
    // SKIP test_test_mempool_accept(wallet_client);
    // SKIP test_wallet_create_funded_psbt(wallet_client);
    // SKIP test_wallet_process_psbt(wallet_client);
    // SKIP test_combine_psbt(wallet_client);
    // SKIP test_finalize_psbt(wallet_client);
    // SKIP test_list_received_by_address(wallet_client);
    test_scantxoutset(wallet_client);
    test_import_public_key(wallet_client);
    test_import_priv_key(wallet_client);
    test_import_address(wallet_client);
    test_import_address_script(wallet_client);
    test_estimate_smart_fee(wallet_client);
    test_ping(wallet_client);
    // SKIP test_get_peer_info(wallet_client);
    test_rescan_blockchain(wallet_client);
    test_create_wallet(wallet_client, &|name| node.rpc_client_for_wallet(name), true);
    test_get_tx_out_set_info(wallet_client);
    test_get_chain_tips(wallet_client);
    test_get_net_totals(wallet_client);
    test_get_network_hash_ps(wallet_client);
    test_uptime(wallet_client);
    test_getblocktemplate(wallet_client);
    test_add_node(wallet_client);
    test_get_added_node_info(wallet_client);
    test_get_node_addresses(wallet_client);
    test_disconnect_node(wallet_client);
    test_add_ban(wallet_client);
    test_set_network_active(wallet_client);
    // //TODO import_multi(
    // //TODO verify_message(
    // //TODO wait_for_new_block(&self, timeout: u64) -> Result<json::BlockRef> {
    // //TODO wait_for_block(
    // //TODO get_descriptor_info(&self, desc: &str) -> Result<json::GetDescriptorInfoResult> {
    // //TODO derive_addresses(&self, descriptor: &str, range: Option<[u32; 2]>) -> Result<Vec<Address>> {
    // //TODO encrypt_wallet(&self, passphrase: &str) -> Result<()> {
    // //TODO get_by_id<T: queryable::Queryable<Self>>(
    // //TODO add_multisig_address(
    // //TODO load_wallet(&self, wallet: &str) -> Result<json::LoadWalletResult> {
    // //TODO unload_wallet(&self, wallet: Option<&str>) -> Result<()> {
    // //TODO backup_wallet(&self, destination: Option<&str>) -> Result<()> {
}

fn test_evo_node_endpoints(evo_client: &Client, pro_tx_hash: ProTxHash) {
    test_get_masternode_count(evo_client);
    test_get_masternode_list(evo_client);

    // TODO: Requested wallet does not exist or is not loaded
    // test_get_masternode_outputs(evo_client);

    // SKIP test_get_masternode_payments(evo_client);
    test_get_masternode_status(evo_client, pro_tx_hash);
    test_get_masternode_winners(evo_client);
    test_get_quorum_list(evo_client);
    test_get_quorum_listextended(evo_client);
    // SKIP test_get_quorum_info(evo_client);
    test_get_quorum_dkgstatus(evo_client);
    test_get_quorum_sign(evo_client);

    // TODO: fix
    // test_get_quorum_getrecsig(evo_client);

    test_get_quorum_hasrecsig(evo_client);
    test_get_quorum_isconflicting(evo_client);

    // TODO: fix - needs real protx hash
    // test_get_quorum_memberof(evo_client);
    // TODO: fix - needs real block hash
    // test_get_quorum_rotationinfo(evo_client);

    test_get_quorum_selectquorum(evo_client);

    // TODO: fix - needs real hash
    // test_get_quorum_verify(evo_client);

    test_get_bls_fromsecret(evo_client);
    test_get_bls_generate(evo_client);

    // SKIP test_get_protx_diff(evo_client);
    test_get_protx_info(evo_client, pro_tx_hash);

    // SKIP test_get_protx_list(evo_client);
    // TODO: fix - needs real hash
    // test_get_protx_register(evo_client);
    // TODO: fix - needs real hash
    // test_get_protx_register_fund(evo_client);
    // TODO: fix - needs real hash
    // test_get_protx_register_prepare(evo_client);
    // TODO: fix - needs real hash
    // test_get_protx_register_submit(evo_client);
    // TODO: fix - needs real hash
    // test_get_protx_revoke(evo_client)
    // TODO: fix - needs real hash
    // test_get_protx_update_registrar(evo_client);
    // TODO: fix - run masternode
    // test_get_protx_update_service(evo_client);
    // TODO: fix - needs real hash
    // test_get_verifychainlock(evo_client);
    // TODO: fix - needs real hash
    // test_get_verifyislock(evo_client);

    test_get_asset_unlock_statuses(evo_client);
}
