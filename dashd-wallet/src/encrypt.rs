//! `encryptwallet`, `walletpassphrase`, `walletlock` and `walletpassphrasechange`.

use dashd_wallet_api::{LockState, SecretBytes, Wallet as _, WalletError, flags};

use crate::db::{RebuildError, Storage, copy_rows};
use crate::keys::{Kdf, Keystore, UnlockError};
use crate::notify::{may_wait, not_in_with};
use crate::spk::{legacy, rows};
use crate::state::{Transaction, WalletState};
use crate::stored::{FEATURE_WALLETCRYPT, LoadError, put_version};
use crate::wallet::LoadedWallet;
use crate::{Result, lock};

// Core: wallet/rpc/encrypt.cpp:62
const MAX_SLEEP_TIME: i64 = 100_000_000;

// Core: wallet/wallet.cpp:404
pub(crate) const PASSPHRASE_WITHOUT_KEYS: &str = "Passphrase provided but private keys are \
     disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets \
     with private keys disabled.";

// Core: wallet/rpc/encrypt.cpp:48, :145, :208
fn unencrypted(command: &str) -> WalletError {
    WalletError::WrongEncState(format!(
        "Error: running with an unencrypted wallet, but {command} was called."
    ))
}

// Core: wallet/rpc/encrypt.cpp:85, :162, :274
fn not_empty(passphrase: &SecretBytes) -> Result<()> {
    if passphrase.as_bytes().is_empty() {
        return Err(WalletError::InvalidParameter("passphrase cannot be empty".into()));
    }
    Ok(())
}

pub(crate) fn encryption_failed() -> WalletError {
    WalletError::EncryptionFailed("Error: Failed to encrypt the wallet.".into())
}

/// `with_null` is Core's text for a wrong passphrase that has a null character.
pub(crate) fn unlock_error(
    error: UnlockError,
    passphrase: &SecretBytes,
    with_null: &str,
) -> WalletError {
    match error {
        UnlockError::WrongPassphrase => {
            let text = match passphrase.as_bytes().contains(&0) {
                true => with_null,
                false => "Error: The wallet passphrase entered was incorrect.",
            };
            WalletError::PassphraseIncorrect(text.into())
        }
        UnlockError::Corrupt => corrupt(),
        UnlockError::Other(text) => WalletError::Misc(format!("Error unlocking wallet: {text}")),
    }
}

// Core: wallet/scriptpubkeyman.cpp:221, :2278
fn corrupt() -> WalletError {
    tracing::info!("The wallet is probably corrupted: Some keys decrypt but not all.");
    WalletError::Misc(
        "Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt."
            .into(),
    )
}

/// Whether the secret keys are those of the descriptors, which a load of a locked wallet cannot tell.
/// The master key's own tag has shown that the passphrase is right, so where Core says so when no key
/// decrypts, the file is corrupt here too.
pub(crate) fn keys_match(state: &WalletState, keys: &Keystore) -> Result<bool> {
    if state.legacy().is_none() {
        return Ok(keys.imported_keys_open()
            && rows::match_keys(state.registry(), keys)
            && state.sql(|conn| rows::check_secrets(conn, keys))?);
    }
    state.sql(|conn| match legacy::rows::check_secrets(conn, keys, &state.params) {
        Err(LoadError::Io(e)) => Err(e),
        checked => Ok(checked.is_ok()),
    })
}

impl WalletState {
    fn tell_lock_state(&mut self) {
        let state = self.keys().lock_state();
        self.notify(move |wallet, l| l.lock_state_changed(wallet, state));
    }

    // Core: wallet/rpc/encrypt.cpp:253-280, wallet/wallet.cpp:843
    fn check_encrypt(&self) -> Result<()> {
        if self.flags() & flags::DISABLE_PRIVATE_KEYS != 0 {
            return Err(WalletError::EncryptionFailed(
                "Error: wallet does not contain private keys, nothing to encrypt.".into(),
            ));
        }
        if self.keys().lock_state() != LockState::Unencrypted {
            return Err(WalletError::WrongEncState(
                "Error: running with an encrypted wallet, but encryptwallet was called.".into(),
            ));
        }
        self.check()
    }

    /// Encrypts the secret keys and puts a new file in the place of the one that has them in clear.
    /// The wallet ends locked.
    fn encrypt(&mut self, passphrase: &SecretBytes, storage: &Storage, kdf: &Kdf) -> Result<()> {
        let keys = self.keys().encrypted(passphrase, kdf).ok_or_else(encryption_failed)?;
        let before = self.keys().locked_copy();
        // Core: wallet/wallet.cpp:910
        let version = self.version.max(FEATURE_WALLETCRYPT);
        let rebuilt = storage.rebuild(self.file(), |old, new| {
            copy_rows(old, new, &["schema_versions", "keystore", "imported", "sealed"])?;
            put_version(new, version)?;
            keys.write(new)?;
            for (source, id, key) in keys.imported() {
                rows::put_sealed(new, source, id, key)?;
            }
            legacy::rows::put_encrypted(old, &before, new, &keys)
        });
        let wiped = match rebuilt {
            Ok(wiped) => wiped,
            Err(RebuildError::Kept(e)) => {
                tracing::error!("Wallet {}: it is not encrypted: {e}", self.tag());
                return Err(encryption_failed());
            }
            Err(RebuildError::Lost(e)) => {
                return Err(self.fail(format!(
                    "The wallet's file was lost while it was encrypted: {e}. Unload the wallet and \
                     load it again."
                )));
            }
        };
        *self.keys_mut() = keys;
        self.version = version;
        let mut transaction = Transaction::new(self);
        let filled =
            transaction.state().pool_after_encryption().and_then(|()| transaction.commit());
        let filled = filled.map(|notices| self.hold_notices(notices));
        self.keys_mut().lock();
        self.tell_lock_state();
        filled?;
        wiped.map_err(|e| {
            tracing::error!("Wallet {}: its file without encryption is left: {e}", self.tag());
            WalletError::EncryptionFailed(format!(
                "Error: The wallet is encrypted, but its file from before is still there: {e}. \
                 Unloading the wallet tries again to remove it."
            ))
        })
    }

    /// The new relock time.
    // Core: wallet/rpc/encrypt.cpp:47-103, wallet/wallet.cpp:4234
    fn unlock(
        &mut self,
        passphrase: &SecretBytes,
        timeout: i64,
        mixing_only: bool,
        kdf: &Kdf,
    ) -> Result<i64> {
        let before = self.keys().lock_state();
        if before == LockState::Unencrypted {
            return Err(unencrypted("walletpassphrase"));
        }
        if timeout < 0 {
            return Err(WalletError::InvalidParameter("Timeout cannot be negative.".into()));
        }
        if mixing_only && before == LockState::Unlocked {
            return Err(WalletError::AlreadyUnlocked(
                "Error: Wallet is already fully unlocked.".into(),
            ));
        }
        not_empty(passphrase)?;
        self.check()?;
        self.open_keys(passphrase, mixing_only, kdf)?;
        self.top_up(None)?;
        self.backups().key_pool_filled();
        self.relock_time = self.chain().now().saturating_add(timeout);
        if self.keys().lock_state() != before {
            self.tell_lock_state();
        }
        Ok(self.relock_time)
    }

    /// `Unlock`.
    // Core: wallet/wallet.cpp:4234
    fn open_keys(&mut self, passphrase: &SecretBytes, mixing_only: bool, kdf: &Kdf) -> Result<()> {
        self.note_lock();
        let upgraded = self.keys_mut().unlock(passphrase, mixing_only, kdf).map_err(|e| {
            unlock_error(
                e,
                passphrase,
                "Error: The wallet passphrase entered is incorrect. It contains a null character \
                 (ie - a zero byte). If the passphrase was set with a version of this software \
                 prior to 23.0, please try again with only the characters up to — but not \
                 including — the first null character. If this is successful, please set a new \
                 passphrase to avoid this issue in the future.",
            )
        })?;
        if !self.keys().checked {
            if !keys_match(self, self.keys())? {
                return Err(corrupt());
            }
            self.keys_mut().checked = true;
        }
        if upgraded {
            self.write(|state| state.change(|conn| state.keys().write(conn)))?;
        }
        Ok(())
    }

    /// Locks an encrypted wallet and unlocks it with `passphrase`, which may fail on the way. The
    /// relock time stays.
    pub(crate) fn reopen_keys(&mut self, passphrase: &SecretBytes, kdf: &Kdf) -> Result<()> {
        if self.keys().lock_state() == LockState::Unencrypted {
            return Err(unencrypted("walletpassphrase"));
        }
        self.close_keys();
        self.open_keys(passphrase, false, kdf)?;
        self.tell_lock_state();
        // Core: wallet/wallet.cpp:4257
        if self.backups().state() == -2 {
            self.top_up(None)?;
            self.backups().key_pool_filled();
        }
        Ok(())
    }

    /// `Lock`.
    pub(crate) fn close_keys(&mut self) {
        self.keys_mut().lock();
        self.tell_lock_state();
    }

    /// Opens the secret keys of an encrypted wallet that is to be migrated, and writes nothing.
    // Core: wallet/wallet.cpp:5211-5225
    pub(crate) fn unlock_to_migrate(
        &mut self,
        passphrase: Option<&SecretBytes>,
        kdf: &Kdf,
    ) -> Result<()> {
        let refused = |has_null| {
            let text = match has_null {
                true => {
                    "Error: Wallet decryption failed, the wallet passphrase entered was incorrect. \
                     The passphrase contains a null character (ie - a zero byte). If this \
                     passphrase was set with a version of this software prior to 25.0, please try \
                     again with only the characters up to — but not including — the first null \
                     character."
                }
                false => {
                    "Error: Wallet decryption failed, the wallet passphrase was not provided or \
                     was incorrect."
                }
            };
            WalletError::Wallet(text.into())
        };
        let passphrase = passphrase.ok_or_else(|| refused(false))?;
        self.keys_mut().unlock(passphrase, false, kdf).map_err(|e| match e {
            UnlockError::WrongPassphrase => refused(passphrase.as_bytes().contains(&0)),
            e => unlock_error(e, passphrase, ""),
        })?;
        match keys_match(self, self.keys())? {
            true => Ok(()),
            false => Err(corrupt()),
        }
    }

    fn lock_keys(&mut self) {
        self.relock_time = 0;
        self.close_keys();
    }

    /// Changes the file first and the memory after it, so that the passphrase that opens one opens
    /// the other.
    // Core: wallet/rpc/encrypt.cpp:144-178, wallet/wallet.cpp:622
    fn change_passphrase(&mut self, old: &SecretBytes, new: &SecretBytes, kdf: &Kdf) -> Result<()> {
        self.check()?;
        let check = |keys: &Keystore| keys_match(self, keys);
        let changed = match self.keys().with_passphrase(old, new, kdf, check) {
            Ok(changed) => changed,
            Err(e) => {
                // Core locks before it tries the passphrase and stays locked when it is wrong. It
                // leaves the relock time, which `getwalletinfo` goes on to show.
                if self.keys().lock_state() != LockState::Locked {
                    self.close_keys();
                }
                return Err(unlock_error(
                    e,
                    old,
                    "Error: The old wallet passphrase entered is incorrect. It contains a null \
                     character (ie - a zero byte). If the old passphrase was set with a version of \
                     this software prior to 23.0, please try again with only the characters up to \
                     — but not including — the first null character.",
                ));
            }
        };
        let mut transaction = Transaction::new(self);
        transaction.state().write(|state| state.change(|conn| changed.write(conn)))?;
        transaction.commit()?;
        self.keys_mut().accept(changed);
        Ok(())
    }
}

impl LoadedWallet {
    // Core: wallet/rpc/encrypt.cpp:150, :213, :263
    pub(crate) fn refuse_during_scan(&self, before: &str) -> Result<()> {
        if self.scan.needs_passphrase() {
            return Err(WalletError::Wallet(format!(
                "Error: the wallet is currently being used to rescan the blockchain for related \
                 transactions. Please call `abortrescan` before {before}."
            )));
        }
        Ok(())
    }

    pub(crate) fn encrypt_keys(&self, passphrase: &SecretBytes) -> Result<()> {
        may_wait()?;
        let check = |state: &WalletState| {
            state.check_encrypt()?;
            not_empty(passphrase)
        };
        self.scope(|ops| check(ops.state))?;
        self.kdf.calibrate();
        let relocking = self.relocking_after_scan();
        let done = self.alone(|state| {
            check(state)?;
            state.encrypt(passphrase, &self.storage, &self.kdf)
        });
        drop(relocking);
        self.deliver();
        done
    }

    /// Tries again to remove the file that an encryption left. The next load does it otherwise.
    pub(crate) fn wipe_left(&self) {
        // Err: the wallet is unloaded.
        let _ = self.at_any_rate(|state| {
            if let Err(e) = self.storage.wipe_left(state.file()) {
                tracing::error!("Wallet {}: its file without encryption is left: {e}", state.tag());
            }
            Ok(())
        });
    }

    pub(crate) fn unlock_keys(
        &self,
        passphrase: &SecretBytes,
        timeout_secs: i64,
        mixing_only: bool,
    ) -> Result<()> {
        not_in_with()?;
        let timeout = timeout_secs.min(MAX_SLEEP_TIME);
        let unlocking = lock(&self.unlocking);
        let relock_time =
            self.silently(|ops| ops.state.unlock(passphrase, timeout, mixing_only, &self.kdf));
        if let Ok(relock_time) = relock_time {
            // Core: wallet/rpc/encrypt.cpp:121
            self.arm("lockwallet", relock_time, timeout);
        }
        drop(unlocking);
        self.deliver();
        relock_time.map(drop)
    }

    /// The [`relock`](Self::relock) that waited for a scan. The timer has a name of its own, since
    /// the scans of two of them can end in any order.
    pub(crate) fn relock_after_scan(&self, relock_time: i64) {
        self.arm(&format!("relock{relock_time}"), relock_time, 0);
    }

    /// Runs [`relock`](Self::relock) after `delay` seconds. It replaces a timer with this `name`.
    fn arm(&self, name: &str, relock_time: i64, delay: i64) {
        let me = self.weak();
        let relock = move || {
            if let Some(wallet) = me.upgrade() {
                wallet.relock(relock_time);
            }
        };
        self.chain.run_later(&format!("{name}({})", self.name()), delay, Box::new(relock));
    }

    /// Locks the wallet unless it was locked or unlocked again since `relock_time` was set. When a
    /// scan needs the passphrase, that waits for its end.
    // Core: wallet/rpc/encrypt.cpp:111-120
    pub(crate) fn relock(&self, relock_time: i64) {
        let relocking = lock(&self.relocking);
        // Err: the wallet is unloaded.
        let _ = self.at_any_rate(|state| {
            if state.relock_time == relock_time && !self.scan.defer_relock(relock_time) {
                state.lock_keys();
            }
            Ok(())
        });
        drop(relocking);
        self.deliver();
    }

    pub(crate) fn lock_keys(&self) -> Result<()> {
        not_in_with()?;
        let relocking = lock(&self.relocking);
        let done = self.at_any_rate(|state| {
            if state.keys().lock_state() == LockState::Unencrypted {
                return Err(unencrypted("walletlock"));
            }
            self.refuse_during_scan("locking the wallet")?;
            state.lock_keys();
            Ok(())
        });
        drop(relocking);
        self.deliver();
        done
    }

    pub(crate) fn change_keys_passphrase(
        &self,
        old: &SecretBytes,
        new: &SecretBytes,
    ) -> Result<()> {
        let check = |state: &WalletState| {
            if state.keys().lock_state() == LockState::Unencrypted {
                return Err(unencrypted("walletpassphrasechange"));
            }
            self.refuse_during_scan("changing the passphrase")?;
            not_empty(old)?;
            not_empty(new)
        };
        self.scope(|ops| check(ops.state))?;
        self.kdf.calibrate();
        let relocking = lock(&self.relocking);
        let done = self.alone(|state| {
            check(state)?;
            state.change_passphrase(old, new, &self.kdf)
        });
        drop(relocking);
        self.deliver();
        done
    }
}
