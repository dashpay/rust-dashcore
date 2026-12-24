mod chain_tip;
mod chain_work;
mod checkpoint;
mod event_handler;
mod filter;
mod header_storage;
mod metadata_storage;
mod network;
mod types;
mod wallet;

use std::fs;
use std::path::Path;
use std::time::Duration;

use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::QuorumHash;

/// Default timeout for sync operations in integration tests.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(180);

/// Flips a bit of the file at `path`, so reading it fails its checksum, and returns its
/// original bytes.
pub fn corrupt_file(path: &Path) -> Vec<u8> {
    let original = fs::read(path).unwrap();
    let mut corrupted = original.clone();
    corrupted[0] ^= 1;
    fs::write(path, corrupted).unwrap();
    original
}

pub use dashcore_rpc::test_utils::{
    retain_test_dir, ControllerInfo, DashCoreNode, DashdTestContext, MasternodeInfo,
    MasternodeTestContext, NetworkMetadata, TestChain, WalletFile,
};
pub use event_handler::TestEventHandler;
pub use header_storage::{FailingFrom, MockHeaderStorage};
pub use metadata_storage::FailingMetadataStorage;
pub use network::{
    get_block, get_cfheaders, get_cfilter_range, get_cfilters, test_socket_address,
    MockNetworkManager,
};
pub use wallet::{
    create_test_wallet, default_test_account_options, init_test_logging,
    next_unused_receive_address,
};

pub use crate::sml_engine::{FeedError, MasternodeListEngine, WORK_DIFF_DEPTH};

/// Storage types for tests and benches that open the client's storage directly.
pub use crate::storage::{
    BlockHeaderStorage, BlockStorage, DiskStorageManager, FilterHeaderStorage, FilterStorage,
    MasternodeStorage, MetadataStorage, PersistentBlockHeaderStorage, PersistentBlockStorage,
    PersistentFilterHeaderStorage, PersistentFilterStorage, PersistentMasternodeStorage,
    PersistentMetadataStorage, PersistentStorage, StorageManager,
};

/// The client's masternode list engine, for tests that inspect its state.
pub fn masternode_list_engine<W, N>(
    client: &crate::client::DashSpvClient<W, N>,
) -> crate::error::Result<
    std::sync::Arc<
        tokio::sync::RwLock<MasternodeListEngine<crate::storage::PersistentBlockHeaderStorage>>,
    >,
>
where
    W: key_wallet_manager::WalletInterface,
    N: crate::network::NetworkManager,
{
    client.masternode_list_engine()
}

/// Sets the verification status of a quorum in `engine` without validating it, for tests
/// that need a quorum in a given status.
pub fn set_quorum_status<H: BlockHeaderStorage>(
    engine: &mut MasternodeListEngine<H>,
    llmq_type: LLMQType,
    quorum_hash: QuorumHash,
    status: LLMQEntryVerificationStatus,
) {
    engine.set_quorum_status(llmq_type, quorum_hash, status);
}
