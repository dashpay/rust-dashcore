//! [`Wallet`]: one loaded wallet's handle.

use std::any::Any;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use dash_consensus::primitives::OutPoint;

use crate::Script;
use crate::error::WalletError;
use crate::events::{Subscription, WalletListener};
use crate::keys::SecretBytes;
use crate::ops::WalletOps;

/// A loaded wallet (Core's `CWallet`). A handle is an `Arc`; unloading waits for every other one,
/// so whoever keeps one keeps a `Weak`.
pub trait Wallet: Send + Sync {
    fn name(&self) -> &str;

    fn kind(&self) -> WalletKind;

    /// `BlockUntilSyncedToCurrentChain`. Never inside [`with`](Self::with).
    // Core: wallet/wallet.cpp:1652
    fn sync_with_chain(&self) -> Result<(), WalletError>;

    /// Runs `f` once under the wallet lock (Core's `LOCK(cs_wallet)`). What `f` writes is one
    /// transaction, committed when it returns Ok and rolled back when it returns Err. A single
    /// write that returns Err leaves nothing behind, and `f` may go on. See [`with_ops`].
    fn with(
        &self,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<(), WalletError>,
    ) -> Result<(), WalletError>;

    /// [`with`](Self::with) for a change of the lock state: it waits for the end of a scan that
    /// needs the passphrase, and none begins before `f` is done. Never inside `with`.
    // Core: wallet/wallet.h:747
    fn with_no_unlocked_scan(
        &self,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<(), WalletError>,
    ) -> Result<(), WalletError>;

    /// `EncryptWallet`. It waits as [`with_no_unlocked_scan`](Self::with_no_unlocked_scan) does,
    /// for `upgradetohd`; `encryptwallet` refuses before it comes here.
    // Core: wallet/rpc/encrypt.cpp:225, wallet/wallet.cpp:843
    fn encrypt(&self, passphrase: &SecretBytes) -> Result<(), WalletError>;

    /// `walletpassphrase`, the relock timer included. It tops up the key pool. One call at a time:
    /// the next starts once the timer is armed, so the last call's timer is the one that stays.
    // Core: wallet/rpc/encrypt.cpp:10, wallet/wallet.cpp:4234
    fn unlock(
        &self,
        passphrase: &SecretBytes,
        timeout_secs: i64,
        mixing_only: bool,
    ) -> Result<(), WalletError>;

    /// `walletlock`.
    // Core: wallet/rpc/encrypt.cpp:184, wallet/wallet.cpp:4214
    fn lock(&self) -> Result<(), WalletError>;

    /// `walletpassphrasechange`.
    // Core: wallet/rpc/encrypt.cpp:126, wallet/wallet.cpp:622
    fn change_passphrase(&self, old: &SecretBytes, new: &SecretBytes) -> Result<(), WalletError>;

    /// `WalletRescanReserver::reserve`: `None` while another reservation exists. Without a
    /// passphrase it takes no wallet lock, and neither does dropping it, so both may be done
    /// inside [`with`](Self::with).
    // Core: wallet/wallet.h:1268
    fn reserve_rescan(&self, with_passphrase: bool) -> Option<Box<dyn RescanReservation>>;

    /// `ScanForWalletTransactions`; the wallet lock is taken per block.
    // Core: wallet/wallet.cpp:2041
    fn rescan(
        &self,
        reservation: &dyn RescanReservation,
        request: RescanRequest,
    ) -> Result<RescanResult, WalletError>;

    /// `RescanFromTime`: the time from which the scan is complete.
    // Core: wallet/wallet.cpp:1997
    fn rescan_from_time(
        &self,
        reservation: &dyn RescanReservation,
        time: i64,
        update: bool,
    ) -> Result<i64, WalletError>;

    /// `abortrescan`: false when nothing is scanning or an abort is already asked for, and for the
    /// scan of a light client, which goes on.
    // Core: wallet/rpc/backup.cpp:199
    fn abort_rescan(&self) -> bool;

    /// The scan in progress, for as long as its reservation lives: `aborting` still answers after
    /// the scan has returned. Under a light client also from when it is behind until it has looked at
    /// every block. Takes no lock.
    // Core: wallet/wallet.h:722-726
    fn scanning(&self) -> Option<ScanProgress>;

    /// `BackupWallet`.
    // Core: wallet/wallet.cpp:3749
    fn backup(&self, dest: &Path) -> Result<(), WalletError>;

    /// `AutoBackupWallet`: Ok, with no backup made, when they are off or not needed.
    // Core: wallet/wallet.cpp:3759
    fn auto_backup(&self) -> Result<(), WalletError>;

    fn subscribe(&self, listener: Arc<dyn WalletListener>) -> Subscription;

    /// What a light client watches for this wallet.
    fn monitor_set(&self) -> MonitorSet;
}

impl fmt::Debug for dyn Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wallet({:?})", self.name())
    }
}

/// [`Wallet::with`] for a closure that returns a value.
pub fn with_ops<T>(
    wallet: &dyn Wallet,
    f: impl FnOnce(&mut dyn WalletOps) -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    let mut f = Some(f);
    let mut out = None;
    wallet.with(&mut |ops| {
        let f = f.take().expect("a wallet runs the closure once");
        out = Some(f(ops)?);
        Ok(())
    })?;
    Ok(out.expect("a wallet runs the closure before it returns Ok"))
}

/// Core's `WALLET_FLAG_DESCRIPTORS`, fixed at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletKind {
    Descriptor,
    Legacy,
}

/// The one rescan a wallet runs at a time, released on drop. It keeps no strong handle to its
/// wallet, so its owner may unload the wallet; a wallet refuses another wallet's, which it tells
/// apart through `Any`.
// Core: wallet/wallet.h:1268 WalletRescanReserver
pub trait RescanReservation: Any + Send {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RescanRequest {
    pub start_height: i32,
    /// The tip when `None`.
    pub stop_height: Option<i32>,
    /// Core's `fUpdate`: write transactions the wallet already has again.
    pub update: bool,
}

/// Core's `ScanResult`.
// Core: wallet/wallet.h:785
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RescanResult {
    pub status: ScanStatus,
    pub start_height: i32,
    /// `last_scanned_height`: `None` when no block was scanned.
    pub stop_height: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStatus {
    Success,
    Failure,
    UserAbort,
    /// A light client was asked to look for the blocks, and goes on in the background.
    Requested,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScanProgress {
    pub duration_secs: u64,
    /// 0.0 to 1.0.
    pub progress: f64,
    /// `IsAbortingRescan`.
    pub aborting: bool,
    /// `IsScanningWithPassphrase`: locking, encrypting and a passphrase change are refused.
    pub with_passphrase: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorSet {
    pub scripts: Vec<Script>,
    /// Owned outputs that are not spent.
    pub outpoints: Vec<OutPoint>,
    /// Rises whenever `scripts` grows.
    pub generation: u64,
    /// Rises only when scripts arrive from outside a block or a transaction: an import, a new
    /// descriptor or account, never a pool top-up.
    pub import_generation: u64,
}
