use dash_consensus::primitives::OutPoint;

use crate::Amount;
use crate::error::WalletError;

pub trait CoinJoinOps {
    /// `GetCoinJoinSalt`.
    // Core: wallet/coinjoin.cpp:30
    fn coinjoin_salt(&self) -> [u8; 32];

    /// `SetCoinJoinSalt`.
    // Core: wallet/coinjoin.cpp:38
    fn set_coinjoin_salt(&mut self, salt: [u8; 32]) -> Result<(), WalletError>;

    /// `GetRealOutpointCoinJoinRounds`.
    // Core: wallet/coinjoin.cpp:261
    fn coinjoin_rounds(&self, outpoint: &OutPoint) -> i32;

    /// `IsFullyMixed`.
    // Core: wallet/coinjoin.cpp:405
    fn is_fully_mixed(&self, outpoint: &OutPoint) -> bool;

    /// `GetAnonymizableBalance`.
    // Core: wallet/coinjoin.cpp:522
    fn anonymizable_balance(&self, skip_denominated: bool, skip_unconfirmed: bool) -> Amount;

    /// `nKeysLeftSinceAutoBackup`.
    // Core: wallet/wallet.h:604
    fn keys_left_since_backup(&self) -> i64;

    /// Sets `nKeysLeftSinceAutoBackup` to 0.
    fn clear_keys_left(&mut self) -> Result<(), WalletError>;

    fn auto_backup_state(&self) -> AutoBackup;
}

/// Core's `nWalletBackups`, and the keys left while it is positive.
// Core: util/system.cpp:75
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoBackup {
    /// A descriptor wallet.
    NotNeeded,
    /// 0: `-createwalletbackups=0`.
    Off,
    /// -1.
    Failed,
    /// -2: the wallet was locked, so its key pool was not filled first.
    KeypoolNotFilled,
    /// `nKeysLeftSinceAutoBackup`.
    KeysLeft(i64),
}
