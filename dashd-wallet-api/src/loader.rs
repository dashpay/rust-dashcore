//! [`WalletLoader`]: the set of loaded wallets and the wallet directory.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::chain::ChainNotifications;
use crate::error::WalletError;
use crate::events::{LoaderListener, Subscription};
use crate::import::{ImportReport, WalletImport};
use crate::keys::SecretBytes;
use crate::wallet::Wallet;

/// Core's `WalletContext` and the functions over it.
// Core: wallet/context.h, wallet/wallet.cpp:124-592
pub trait WalletLoader: Send + Sync {
    /// `GetWalletDir`.
    // Core: wallet/walletutil.cpp:11
    fn wallet_dir(&self) -> PathBuf;

    /// `ListDatabases`: the names of the wallets on disk, loaded or not.
    // Core: wallet/db.cpp:19
    fn list_wallet_dir(&self) -> Result<Vec<String>, WalletError>;

    /// `GetWallets`: the loaded wallets in load order.
    // Core: wallet/wallet.cpp:175
    fn wallets(&self) -> Vec<Arc<dyn Wallet>>;

    /// `GetWallet`.
    // Core: wallet/wallet.cpp:188
    fn get(&self, name: &str) -> Option<Arc<dyn Wallet>>;

    /// `CreateWallet`.
    // Core: wallet/wallet.cpp:378
    fn create(&self, name: &str, opts: CreateOptions) -> Result<Loaded, WalletError>;

    /// `LoadWallet`: tells [`loaded`](LoaderListener::loaded), delivers the notices from the load,
    /// and then lists the wallet.
    // Core: wallet/wallet.cpp:365
    fn load(&self, name: &str, load_on_startup: Option<bool>) -> Result<Loaded, WalletError>;

    /// `RemoveWallet` then `UnloadWallet`: takes the caller's handle, and returns the warnings
    /// once every other handle is gone, the file is closed and its lock released.
    // Core: wallet/wallet.cpp:142, :251
    fn unload(
        &self,
        wallet: Arc<dyn Wallet>,
        load_on_startup: Option<bool>,
    ) -> Result<Vec<String>, WalletError>;

    /// `RestoreWallet`.
    // Core: wallet/wallet.cpp:507
    fn restore(
        &self,
        backup: &Path,
        name: &str,
        load_on_startup: Option<bool>,
    ) -> Result<Loaded, WalletError>;

    /// Builds a new wallet from `plan`, all or nothing, and leaves it unloaded.
    fn import(&self, name: &str, plan: WalletImport) -> Result<ImportReport, WalletError>;

    /// The plan of a loaded wallet, with its secret keys in the clear:
    /// [`import`](Self::import) makes the same wallet of it. An encrypted wallet has to be unlocked,
    /// and `encrypt_with` stays for the caller to set. An import refuses two descriptors that only a
    /// signing device can have given: an active one without a range, and one with a hardened step
    /// after its public key.
    fn export(&self, name: &str) -> Result<WalletImport, WalletError>;

    /// `MigrateLegacyToDescriptor`: a legacy wallet, loaded or not, becomes a descriptor wallet of
    /// the same name, and all of its wallets are loaded. `convert` gets the plan of the legacy
    /// wallet with its secret keys in the clear, and says what it becomes; whoever gave `passphrase`
    /// finds the new wallet encrypted with it. An error leaves the legacy wallet as it was, and
    /// loaded if it was or if `convert` was called, once every other handle of it is gone. The
    /// backup may stay. When the disk fails while the wallet is put back, it is not loaded and the
    /// new ones may stay; the error says so.
    // Core: wallet/wallet.cpp:5124
    fn migrate(
        &self,
        name: &str,
        passphrase: Option<&SecretBytes>,
        convert: &mut dyn FnMut(WalletImport) -> Result<Converted, WalletError>,
    ) -> Result<Migrated, WalletError>;

    /// `HandleLoadWallet`.
    // Core: wallet/wallet.cpp:197
    fn subscribe(&self, listener: Arc<dyn LoaderListener>) -> Subscription;

    /// Where a light client sends one loaded wallet's events, when it scans old blocks for that
    /// wallet while the others are at the tip; `None` when `name` is not loaded. It keeps no
    /// strong handle to the wallet, and drops what comes after the wallet's unload.
    fn notifications_for(&self, name: &str) -> Option<Arc<dyn ChainNotifications>>;

    /// Returns once every loaded wallet has applied every event queued for it at the call. Never
    /// inside [`Wallet::with`].
    fn drain(&self) -> Result<(), WalletError>;

    /// `mockscheduler`: what the wallets do every minute comes `by` earlier.
    // Core: scheduler.cpp:80
    fn mock_forward(&self, _by: Duration) {}
}

/// A wallet that was just loaded, and Core's warnings.
#[derive(Debug)]
pub struct Loaded {
    pub wallet: Arc<dyn Wallet>,
    pub warnings: Vec<String>,
}

/// The descriptor wallets that a legacy wallet becomes.
pub struct Converted {
    pub wallet: WalletImport,
    /// New wallets beside it by their full names, without secret keys.
    pub extra: Vec<(String, WalletImport)>,
}

/// `MigrationResult`.
// Core: wallet/wallet.h:1322
#[derive(Debug)]
pub struct Migrated {
    pub wallet: Loaded,
    /// In the order of [`Converted::extra`].
    pub extra: Vec<Loaded>,
    /// The file that has the legacy wallet.
    pub backup: PathBuf,
}

/// `createwallet`'s arguments. The default is Core's: a descriptor wallet with keys.
// Core: wallet/rpc/wallet.cpp:614
#[derive(Debug)]
pub struct CreateOptions {
    pub disable_private_keys: bool,
    pub blank: bool,
    /// Encrypts the wallet at creation.
    pub passphrase: Option<SecretBytes>,
    pub avoid_reuse: bool,
    /// A descriptor wallet, else a legacy one.
    pub descriptors: bool,
    pub load_on_startup: Option<bool>,
    pub external_signer: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions {
            disable_private_keys: false,
            blank: false,
            passphrase: None,
            avoid_reuse: false,
            descriptors: true,
            load_on_startup: None,
            external_signer: false,
        }
    }
}
