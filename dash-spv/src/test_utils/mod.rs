mod chain_args;
mod chain_tip;
mod chain_work;
mod checkpoint;
mod event_handler;
mod filter;
mod header_storage;
mod lag_harness;
pub(crate) mod log_lines;
mod metadata_storage;
mod network;
mod relay;
mod suite_net;
mod types;
pub mod v2_fixture;
mod wallet;

use std::time::Duration;

tokio::task_local! {
    pub static SUBSCRIPTION_CAP: crate::network::SubCap;
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static FAIL_TIP_LOCATOR: ();
}

/// Default timeout for sync operations in integration tests. It only has to catch a client that
/// hangs: two debug clients that each sync 40,000 blocks need over two minutes on a loaded machine.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(300);

pub use chain_args::chain_args;
pub use dashcore_rpc::test_utils::{
    find_available_port, retain_test_dir, retain_test_dir_now, ControllerInfo, DashCoreConfig,
    DashCoreNode, DashdTestContext, MasternodeInfo, MasternodeSetup, MasternodeTestContext,
    NetworkMetadata, NodeImpl, TestChain, WalletFile,
};
pub use event_handler::TestEventHandler;
pub use header_storage::MockHeaderStorage;
pub use lag_harness::{lag_harness, LagHarness};
pub use log_lines::{at_line, AtLine};
pub use metadata_storage::FailingMetadataStorage;
pub use network::{get_block, test_socket_address, MockNetworkManager};
pub use relay::{Frame, Relay, CORE_INBOUND, CORE_OUTBOUND};
pub use suite_net::{assert_no_dial_of_the_other_network, SuiteNetwork};
pub use wallet::{
    create_account_wallet, create_test_wallet, default_test_account_options, init_test_logging,
    next_unused_receive_address,
};

/// Storage types for tests and benches that open the client's storage directly.
pub use crate::storage::{
    BlockHeaderStorage, BlockStorage, DiskStorageManager, FilterHeaderStorage, FilterStorage,
    MetadataStorage, PersistentBlockHeaderStorage, PersistentBlockStorage,
    PersistentFilterHeaderStorage, PersistentFilterStorage, PersistentMetadataStorage,
    PersistentStorage, SpvStore, StorageManager,
};

/// The SPV store's row bounds and schema, for tests that read the store's view or its engine
/// directly.
pub use crate::storage::store::{Bounds, Subscriber, SPV_SCHEMA};

/// The masternode owner's status of a running client, once its masternode sync has linked the
/// owner: its snapshot holds the newest list and its quorums' states.
pub async fn masternode_status<W, N>(
    client: &crate::client::DashSpvClient<W, N>,
) -> Option<tokio::sync::watch::Receiver<crate::client::mn_status::MnStatus>>
where
    W: key_wallet_manager::WalletInterface,
    N: crate::network::NetworkManager,
{
    client.masternode_status().await
}

#[cfg(test)]
pub(crate) fn test_asset_unlock_v2(
    index: u64,
    request_height: u32,
    sig_byte: u8,
) -> dashcore::Transaction {
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::transaction::special_transaction::asset_unlock::qualified_asset_unlock::AssetUnlockPayload;
    use dashcore::transaction::special_transaction::asset_unlock::request_info::AssetUnlockRequestInfo;
    use dashcore::transaction::special_transaction::asset_unlock::unqualified_asset_unlock::AssetUnlockBasePayload;
    use dashcore::transaction::special_transaction::TransactionPayload;
    use dashcore::{QuorumHash, ScriptBuf, Transaction, TxOut};

    Transaction {
        version: 3,
        lock_time: 0,
        input: vec![],
        output: vec![TxOut {
            value: 100_000,
            script_pubkey: ScriptBuf::new_op_return(&[0xab; 4]),
        }],
        special_transaction_payload: Some(TransactionPayload::AssetUnlockPayloadType(
            AssetUnlockPayload {
                base: AssetUnlockBasePayload {
                    version: 2,
                    index,
                    fee: 70_000,
                },
                request_info: AssetUnlockRequestInfo {
                    request_height,
                    quorum_hash: QuorumHash::from_byte_array([0x5f; 32]),
                },
                quorum_sig: BLSSignature::from([sig_byte; 96]),
            },
        )),
    }
}
