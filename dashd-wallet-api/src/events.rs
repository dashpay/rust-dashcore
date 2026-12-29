//! What the loader and the wallets tell their listeners.

use std::fmt;
use std::sync::Arc;

use dash_consensus::primitives::TxHash;

use crate::Script;
use crate::chain::BlockKey;
use crate::keys::LockState;
use crate::ops::TxState;
use crate::wallet::Wallet;

/// Follows [`WalletListener`]'s rule: record and return.
pub trait LoaderListener: Send + Sync {
    /// `HandleLoadWallet`'s callback. The wallet's notices from its load follow, and only then is
    /// it in [`wallets`](crate::WalletLoader::wallets) and [`get`](crate::WalletLoader::get).
    // Core: wallet/wallet.cpp:197
    fn loaded(&self, _wallet: &Arc<dyn Wallet>) {}

    /// `NotifyUnload`: drop every strong handle to the wallet before returning.
    // Core: wallet/wallet.h:1006
    fn unloading(&self, _name: &str) {}
}

/// A listener runs on the thread that made the change, after the commit and with no wallet lock
/// taken. It records what it needs and returns, and never waits. It may call
/// [`with`](Wallet::with) and `subscribe`. [`sync_with_chain`](Wallet::sync_with_chain),
/// [`rescan`](Wallet::rescan), [`rescan_from_time`](Wallet::rescan_from_time),
/// [`encrypt`](Wallet::encrypt) and [`backup`](Wallet::backup), and the loader's `drain`, `load`,
/// `create` and `unload`, fail at once with [`ChainError::NoWait`](crate::ChainError::NoWait) on a
/// thread that is delivering a notice.
pub trait WalletListener: Send + Sync {
    /// `NotifyTransactionChanged`.
    // Core: wallet/wallet.h:1021
    fn transaction_changed(&self, _wallet: &str, _notice: &TxNotice) {}

    /// Where `AddToWallet` runs `-walletnotify`: after each of its
    /// [`transaction_changed`](Self::transaction_changed), whether the transaction is new or not.
    /// `block` is the one that confirms it.
    // Core: wallet/wallet.cpp:1160
    fn transaction_added(&self, _wallet: &str, _txid: &TxHash, _block: Option<&BlockKey>) {}

    /// `NotifyAddressBookChanged`.
    // Core: wallet/wallet.h:1015
    fn address_book_changed(&self, _wallet: &str, _script: &[u8], _change: ChangeType) {}

    /// `NotifyISLockReceived`.
    // Core: wallet/wallet.h:1036
    fn instant_lock_received(&self, _wallet: &str, _txid: &TxHash) {}

    /// `NotifyChainLockReceived`.
    // Core: wallet/wallet.h:1039
    fn chain_lock_received(&self, _wallet: &str, _height: i32) {}

    /// `NotifyStatusChanged`.
    // Core: wallet/wallet.h:1045
    fn lock_state_changed(&self, _wallet: &str, _state: LockState) {}

    /// `NotifyLockedCoinsChanged`.
    // Core: wallet/wallet.h:1033
    fn locked_coins_changed(&self, _wallet: &str) {}

    /// `NotifyCanGetAddressesChanged`.
    // Core: wallet/wallet.h:1030
    fn can_get_addresses_changed(&self, _wallet: &str) {}

    /// [`MonitorSet::scripts`](crate::MonitorSet::scripts) grew by `scripts`.
    fn scripts_added(&self, _wallet: &str, _scripts: &[Script], _generation: u64) {}

    /// `NewKeyPoolCallback`: mixing stops.
    // Core: wallet/wallet.cpp:1812
    fn keypool_replaced(&self, _wallet: &str) {}

    /// `ShowProgress` of a rescan, 0.0 to 1.0.
    // Core: wallet/wallet.h:1024
    fn rescan_progress(&self, _wallet: &str, _progress: f64) {}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxNotice {
    pub txid: TxHash,
    pub change: ChangeType,
    pub state: TxState,
}

/// Core's `ChangeType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeType {
    New,
    Updated,
    Deleted,
}

/// A registered listener; dropping it unsubscribes.
#[must_use = "dropping it unsubscribes at once"]
pub struct Subscription(Option<Box<dyn FnOnce() + Send + Sync>>);

impl Subscription {
    /// A subscription whose drop runs `unsubscribe`.
    pub fn new(unsubscribe: impl FnOnce() + Send + Sync + 'static) -> Subscription {
        Subscription(Some(Box::new(unsubscribe)))
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(unsubscribe) = self.0.take() {
            unsubscribe();
        }
    }
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subscription(..)")
    }
}
