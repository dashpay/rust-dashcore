use dash_consensus::primitives::BlockHash;

use crate::Amount;
use crate::chain::{BlockKey, WalletChain};
use crate::error::WalletError;
use crate::keys::HdInfo;
use crate::ops::Balances;
use crate::wallet::ScanProgress;

/// Core's `WalletFlags`.
// Core: wallet/walletutil.h:31-65
pub mod flags {
    pub const AVOID_REUSE: u64 = 1 << 0;
    pub const KEY_ORIGIN_METADATA: u64 = 1 << 1;
    pub const LAST_HARDENED_XPUB_CACHED: u64 = 1 << 2;
    pub const DISABLE_PRIVATE_KEYS: u64 = 1 << 32;
    pub const BLANK_WALLET: u64 = 1 << 33;
    pub const DESCRIPTORS: u64 = 1 << 34;
    pub const EXTERNAL_SIGNER: u64 = 1 << 35;
}

pub trait InfoOps {
    fn info(&self) -> WalletInfo;

    /// `GetDisplayName`, which starts the wallet's log lines.
    // Core: wallet/wallet.h:1140
    fn display_name(&self) -> String;

    /// The [`flags`] set.
    // Core: wallet/wallet.h:423
    fn flags(&self) -> u64;

    /// `SetWalletFlag` or `UnsetWalletFlag`.
    // Core: wallet/wallet.cpp:1774, :1782
    fn set_flag(&mut self, flag: u64, on: bool) -> Result<(), WalletError>;

    /// `GetLastBlockHash` and `GetLastBlockHeight`.
    // Core: wallet/wallet.h:461, :482
    fn last_block(&self) -> Option<BlockKey>;

    /// Core's `bestblock` record: the locator of the last block the file has, which is what a
    /// restart starts from. Empty when there is none.
    // Core: wallet/walletdb.cpp:193 ReadBestBlock
    fn best_block_locator(&self) -> Vec<BlockHash>;

    /// The earliest birth time of the wallet's keys and scripts. Under a light client, which looks
    /// from there on, it is no later than the start of a scan that is owed.
    fn birth_time(&self) -> Option<i64>;

    /// Since when a scan is owed for an import or a request, until it has been made.
    fn scan_owed(&self) -> Option<i64>;

    /// `GetVersion`.
    // Core: wallet/wallet.h:991
    fn version(&self) -> i32;

    /// `UpgradeWallet`; 0 is the latest version.
    // Core: wallet/wallet.cpp:3697
    fn upgrade(&mut self, version: i32) -> Result<(), WalletError>;

    /// `m_pay_tx_fee`; 0 turns it off.
    // Core: wallet/wallet.h:884
    fn set_pay_tx_fee(&mut self, rate_per_kb: Amount) -> Result<(), WalletError>;

    /// The node, for what a caller reads under the wallet lock.
    fn chain(&self) -> &dyn WalletChain;
}

/// What `getwalletinfo` reports, in its order.
// Core: wallet/rpc/wallet.cpp:190-246
#[derive(Clone, Debug, PartialEq)]
pub struct WalletInfo {
    pub name: String,
    pub version: i32,
    /// `Format()` of the database.
    pub format: &'static str,
    pub balances: Balances,
    pub tx_count: usize,
    /// `GetTimeFirstKey`; legacy wallets only.
    pub time_first_key: Option<i64>,
    pub key_pool_oldest: Option<i64>,
    /// `KeypoolCountExternalKeys`.
    pub key_pool_size: u32,
    pub key_pool_size_internal: u32,
    pub keys_left: i64,
    /// Encrypted wallets only; 0 while locked.
    pub unlocked_until: Option<i64>,
    /// Duffs per kB.
    pub pay_tx_fee: Amount,
    pub hd: Option<HdInfo>,
    pub private_keys_enabled: bool,
    pub avoid_reuse: bool,
    pub scanning: Option<ScanProgress>,
    pub descriptors: bool,
    pub external_signer: bool,
    pub last_processed_block: Option<BlockKey>,
}
