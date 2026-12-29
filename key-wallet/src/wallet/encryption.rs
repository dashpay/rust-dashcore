//! Encrypting a wallet, and locking and unlocking it, as Dash Core's `encryptwallet`,
//! `walletpassphrase`, `walletlock`, `walletpassphrasechange` and `upgradetohd` do. Core
//! citations are to `src/` at v24.0.7.

use std::collections::BTreeSet;

use dashcore::ScriptBuf;
use zeroize::{Zeroize, Zeroizing};

use super::account_check::{check_accounts, given_accounts};
use super::encrypted::{EncryptedWallet, SecretKind, Unlocked};
use super::imported::{ImportedEntry, ImportedSecret};
use super::initialization::{UpgradeError, WalletAccountCreationOptions};
use super::root_extended_keys::RootExtendedPubKey;
use super::{Wallet, WalletType};
use crate::account::{AccountCollection, AccountType};
use crate::crypto::payload::{
    decode_imported_key, decode_wallet_secret, encode_imported_key, encode_wallet_secret,
    record_set_hash, settings_hash, PublicData,
};
use crate::crypto::{
    CryptoError, KdfParams, KdfPolicy, LockState, MasterKey, RecordKind, SealedRecord, SecretUse,
    TamperKind, UnlockMode,
};
use crate::mnemonic::{MnemonicCompat, WalletMnemonic};
use crate::secret::Passphrase;

/// What [`Wallet::unlock`] did besides unlocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct UnlockOutcome {
    /// The master key was encrypted again at the policy's stronger parameters: save the wallet.
    pub kdf_upgraded: bool,
}

/// What [`Wallet::recover_secrets`] got out of an encrypted wallet.
pub struct RecoveredSecrets {
    /// Not encrypted. It has the same ID and network, and no accounts: add those of the wallet's
    /// own seed again with [`Wallet::add_account`]. Its imported entries are those of the old
    /// wallet, also where an entry should not be there. The network and the labels are what the
    /// file says.
    pub wallet: Wallet,
    /// The wallet's own seed or key does not open: `wallet` is a [`WalletType::Seedless`] one.
    /// Also for a wallet that was seedless, whose record is damaged.
    pub root_lost: bool,
    /// The scripts of the secret keys that do not open. They are watched from now on.
    pub lost_keys: Vec<ScriptBuf>,
    /// What each given record holds: `None` for one that does not open, and for one of the
    /// wallet's own kinds. The caller checks their kinds and IDs.
    pub records: Vec<Option<Zeroizing<Vec<u8>>>>,
}

impl Wallet {
    /// Core's `encryptwallet`: encrypts every secret of the wallet, imported keys included.
    /// The wallet ends locked.
    ///
    /// `kdf` is usually [`KdfPolicy::write_params`]. Copies made before, and files, still hold
    /// the secrets in clear.
    ///
    /// # Errors
    /// The wallet is unchanged. `AlreadyEncrypted`; `NoPrivateKeys` for a watch-only or
    /// external-signable wallet; `EmptyPassphrase`; `ForeignAccountKey` for an account the
    /// wallet's own seed does not derive, which could not be told from a forged one later;
    /// `WeakKdf`, `KdfOverBudget` or `KdfAboveCeiling` for parameters `policy` does not write;
    /// `UnsupportedFormat` for a passphrase of the mnemonic near 1 MiB; `Corrupt` when an
    /// imported key is encrypted already; `OutOfMemory`; `Rng`.
    pub fn encrypt(
        &mut self,
        passphrase: &[u8],
        kdf: KdfParams,
        policy: &KdfPolicy,
    ) -> Result<(), CryptoError> {
        if matches!(self.wallet_type, WalletType::Encrypted(_)) {
            return Err(CryptoError::AlreadyEncrypted);
        }
        let kind = SecretKind::of(&self.wallet_type).ok_or(CryptoError::NoPrivateKeys)?;
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        self.check_own_accounts(&self.wallet_type, CryptoError::ForeignAccountKey)?;

        let key = MasterKey::generate()?;
        let master = key.wrap(passphrase, &self.wallet_id, kdf, policy)?;
        let public = self.public_data(&self.wallet_type, self.imported.key_ids(), &self.accounts);
        let secret = self.seal_wallet_type(&key, &self.wallet_type, &public)?;
        let sealed = self
            .imported
            .entries()
            .filter_map(|entry| match entry.secret()? {
                ImportedSecret::Plain(secret) => Some(self.seal_imported(&key, entry, secret)),
                ImportedSecret::Sealed(_) => Some(Err(CryptoError::Corrupt)),
            })
            .collect::<Result<Vec<_>, _>>()?;

        let root_xpub = self.wallet_type.root_key().ok().map(|key| key.to_root_extended_pub_key());
        let encrypted = EncryptedWallet::locked(master, secret, kind, root_xpub);
        self.wallet_type = WalletType::Encrypted(Box::new(encrypted));
        self.imported.replace_secrets(sealed);
        Ok(())
    }

    /// Core's `walletpassphrase`. When to lock again is the caller's
    /// ([`relock_deadline`](crate::crypto::relock_deadline)).
    ///
    /// A wallet that is fully unlocked already only has the passphrase checked, as in Core
    /// (`wallet/wallet.cpp`, `CWallet::Unlock`).
    ///
    /// The public data the wallet acts on is checked against its secrets: an account whose key
    /// was exchanged in the file would hand out somebody else's addresses. Labels, births,
    /// watched entries and contacts' accounts are not covered. The imported keys are counted but
    /// not opened: [`wrong_keys`](Self::wrong_keys) does that.
    ///
    /// # Errors
    /// `NotEncrypted`; `AlreadyUnlocked` for `MixingOnly` while fully unlocked;
    /// `EmptyPassphrase`; `KdfOverBudget`, `KdfAboveCeiling`, `UnsupportedFormat` or
    /// `OutOfMemory` when the wallet asks for more work than `policy` or the machine allows;
    /// `IncorrectPassphrase`. The lock state stays as it was. After `Corrupt` and `Tampered`
    /// the wallet is locked.
    pub fn unlock(
        &mut self,
        passphrase: &[u8],
        mode: UnlockMode,
        policy: &KdfPolicy,
    ) -> Result<UnlockOutcome, CryptoError> {
        let encrypted = self.encrypted()?;
        let mut outcome = UnlockOutcome {
            kdf_upgraded: false,
        };
        let unlocked = encrypted.lock_state() == LockState::Unlocked;
        if unlocked && mode == UnlockMode::MixingOnly {
            return Err(CryptoError::AlreadyUnlocked);
        }
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        let key = MasterKey::unwrap(&encrypted.master, passphrase, &self.wallet_id, policy)?;
        if unlocked {
            return Ok(outcome);
        }
        // Encrypted before the key moves. The wallet can be used without it, so it may fail.
        let stronger = policy
            .is_below_floor(encrypted.master.kdf_params())
            .then(|| key.wrap(passphrase, &self.wallet_id, policy.write_params(), policy).ok())
            .flatten();
        self.unlock_with(key, mode)?;
        if let Some(master) = stronger {
            self.encrypted_mut()?.master = master;
            outcome.kdf_upgraded = true;
        }
        Ok(outcome)
    }

    /// The secrets of an encrypted wallet as a new unencrypted wallet, without any check of the
    /// public data. This is the way out when [`unlock`](Self::unlock) answers `Tampered`: after
    /// a save that stored the core part and the imported entries of different moments, or when
    /// the file was edited. Every secret is opened on its own, so one that is damaged costs only
    /// itself; `records` are those of [`seal_record`](Self::seal_record).
    ///
    /// An edited wallet ID or master-key record is beyond it: the right passphrase is then
    /// `IncorrectPassphrase`.
    ///
    /// # Errors
    /// `NotEncrypted`, `EmptyPassphrase`, and those of [`unlock`](Self::unlock) but `Tampered`
    /// and `AlreadyUnlocked`.
    /// This wallet does not change.
    pub fn recover_secrets(
        &self,
        passphrase: &[u8],
        policy: &KdfPolicy,
        records: &[SealedRecord],
    ) -> Result<RecoveredSecrets, CryptoError> {
        let encrypted = self.encrypted()?;
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        let key = MasterKey::unwrap(&encrypted.master, passphrase, &self.wallet_id, policy)?;
        let root = key.open(&encrypted.secret, &self.wallet_id);
        let (wallet_type, root_lost) = match root.and_then(|payload| decode_wallet_secret(&payload))
        {
            Ok((wallet_type, _)) => (wallet_type, false),
            Err(CryptoError::OutOfMemory) => return Err(CryptoError::OutOfMemory),
            Err(_) => (WalletType::Seedless, true),
        };
        let mut wallet = Self {
            network: self.network,
            wallet_id: self.wallet_id,
            wallet_type,
            accounts: AccountCollection::new(),
            imported: self.imported.clone(),
            stored_id: root_lost,
        };
        wallet.stored_id |= wallet.compute_wallet_id() != self.wallet_id;
        let lost_keys = wallet.imported.open_secrets(|record| {
            let payload = key.open(record, &self.wallet_id).ok()?;
            decode_imported_key(&payload).ok().map(|(secret, _)| secret)
        });
        let open = |record: &SealedRecord| match record.kind() {
            RecordKind::Application(_) => key.open(record, &self.wallet_id).ok(),
            RecordKind::WalletSecret | RecordKind::ImportedKey => None,
        };
        Ok(RecoveredSecrets {
            wallet,
            root_lost,
            lost_keys,
            records: records.iter().map(open).collect(),
        })
    }

    /// Core's `walletlock`: wipes the master key and the secrets in clear. Nothing happens to
    /// an unencrypted wallet.
    pub fn lock(&mut self) {
        if let WalletType::Encrypted(encrypted) = &mut self.wallet_type {
            encrypted.zeroize();
        }
    }

    /// Core's `Lock(fAllowMixing=true)`: a fully unlocked wallet stays unlocked for mixing
    /// only. Nothing happens in any other state.
    pub fn lock_to_mixing_only(&mut self) {
        if let WalletType::Encrypted(encrypted) = &mut self.wallet_type {
            if let Some(unlocked) = &mut encrypted.unlocked {
                unlocked.mode = UnlockMode::MixingOnly;
            }
        }
    }

    /// Core's `walletpassphrasechange`: encrypts the master key under `new`. The secrets stay
    /// encrypted as they are, and the lock state stays as it was, as in Core
    /// (`wallet/wallet.cpp`, `ChangeWalletPassphrase`).
    ///
    /// Older files still open with `old`.
    ///
    /// # Errors
    /// `NotEncrypted`; `EmptyPassphrase` for either; `WeakKdf`, `KdfOverBudget`,
    /// `KdfAboveCeiling` or `UnsupportedFormat` for a `kdf` that `policy` does not write, or
    /// stored parameters it does not read. The lock state stays as it was. After any other
    /// error the wallet is locked: those of [`unlock`](Self::unlock), and `Rng`. The stored
    /// secrets never change on an error.
    pub fn change_passphrase(
        &mut self,
        old: &[u8],
        new: &[u8],
        kdf: KdfParams,
        policy: &KdfPolicy,
    ) -> Result<(), CryptoError> {
        let encrypted = self.encrypted()?;
        let mode = encrypted.unlocked.as_ref().map(|unlocked| unlocked.mode);
        if old.is_empty() || new.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        policy.check_write(kdf)?;
        policy.check_read(encrypted.master.kdf_params())?;
        self.lock();
        let key = MasterKey::unwrap(&self.encrypted()?.master, old, &self.wallet_id, policy)?;
        let master = key.wrap(new, &self.wallet_id, kdf, policy)?;
        self.unlock_with(key, mode.unwrap_or(UnlockMode::Full))?;
        if mode.is_none() {
            self.lock();
        }
        self.encrypted_mut()?.master = master;
        Ok(())
    }

    /// Core's `upgradetohd` for an encrypted seedless wallet; [`Wallet::upgrade_to_hd`] is for
    /// an unencrypted one. The wallet keeps its ID, passphrase and imports, and ends locked.
    ///
    /// # Errors
    /// The stored wallet is unchanged. In Core's order (`wallet/rpc/wallet.cpp`): `AlreadyHd`,
    /// `PrivateKeysDisabled`, `Crypto` with `NotEncrypted` or `EmptyPassphrase`, then
    /// `HasAccounts`; these leave the lock state alone. After every other error the wallet is
    /// locked: those of [`unlock`](Self::unlock), then a refused mnemonic. The length limit for
    /// `passphrase` is the caller's, as for [`Wallet::upgrade_to_hd`].
    pub fn upgrade_to_hd_encrypted(
        &mut self,
        wallet_passphrase: &[u8],
        phrase: &str,
        compat: MnemonicCompat,
        passphrase: Passphrase,
        account_creation_options: WalletAccountCreationOptions,
        policy: &KdfPolicy,
    ) -> Result<(), UpgradeError> {
        self.check_upgradable()?;
        self.encrypted()?;
        if wallet_passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase.into());
        }
        if self.accounts.count() != 0 {
            return Err(UpgradeError::HasAccounts);
        }
        self.lock();
        let master = &self.encrypted()?.master;
        let key = MasterKey::unwrap(master, wallet_passphrase, &self.wallet_id, policy)?;
        self.check_secrets(&key)?;

        let mnemonic = WalletMnemonic::parse(phrase, compat)?;
        let mut hd = self.hd_with_same_id(mnemonic, passphrase, account_creation_options)?;
        let sealed = self.seal_root(&key, &hd)?;
        self.take_root(sealed, core::mem::take(&mut hd.accounts))?;
        self.stored_id = true;
        Ok(())
    }

    /// Gives an encrypted seedless wallet that is fully unlocked the root key of `new`, an
    /// unencrypted wallet of any kind without accounts. It does what
    /// [`upgrade_to_hd_encrypted`](Self::upgrade_to_hd_encrypted) does, without the passphrase
    /// and also for a root key that has no mnemonic, and the wallet stays unlocked. The result
    /// is for [`take_back_root`](Self::take_back_root).
    ///
    /// # Errors
    /// The wallet is unchanged. `AlreadyHd`, `PrivateKeysDisabled`; `Crypto` with
    /// `NotEncrypted`, `Locked` or `MixingOnly`; `HasAccounts` for either wallet; `Crypto` with
    /// `NoPrivateKeys` for a `new` without a root key or that is encrypted.
    pub fn upgrade_to_hd_unlocked(
        &mut self,
        mut new: Wallet,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<ReplacedRoot, UpgradeError> {
        self.check_upgradable()?;
        self.encrypted()?;
        let key = self.master_key(SecretUse::General)?;
        if self.accounts.count() != 0 || new.accounts.count() != 0 {
            return Err(UpgradeError::HasAccounts);
        }
        if SecretKind::of(&new.wallet_type).is_none_or(|kind| kind == SecretKind::Seedless) {
            return Err(CryptoError::NoPrivateKeys.into());
        }
        new.network = self.network;
        new.wallet_id = self.wallet_id;
        new.create_accounts_from_options(account_creation_options)?;
        let sealed = self.seal_root(key, &new)?;
        let (sealed, accounts) = self.take_root(sealed, core::mem::take(&mut new.accounts))?;
        if let Some(unlocked) = &mut self.encrypted_mut()?.unlocked {
            core::mem::swap(&mut *unlocked.wallet_type, &mut new.wallet_type);
        }
        Ok(ReplacedRoot {
            sealed,
            accounts,
            stored_id: core::mem::replace(&mut self.stored_id, true),
        })
    }

    /// Undoes an [`upgrade_to_hd_unlocked`](Self::upgrade_to_hd_unlocked) of this wallet, which
    /// is seedless again and as unlocked as it is now. Its imported keys must be those it had
    /// before the upgrade, or it does not unlock again.
    pub fn take_back_root(&mut self, old: ReplacedRoot) -> Result<(), CryptoError> {
        self.take_root(old.sealed, old.accounts)?;
        self.stored_id = old.stored_id;
        if let Some(unlocked) = &mut self.encrypted_mut()?.unlocked {
            *unlocked.wallet_type = WalletType::Seedless;
        }
        Ok(())
    }

    /// The secrets of `hd` as this wallet stores them.
    fn seal_root(&self, key: &MasterKey, hd: &Wallet) -> Result<SealedRoot, UpgradeError> {
        let public = self.public_data(&hd.wallet_type, self.imported.key_ids(), &hd.accounts);
        Ok(SealedRoot {
            secret: self.seal_wallet_type(key, &hd.wallet_type, &public)?,
            kind: SecretKind::of(&hd.wallet_type).ok_or(CryptoError::NoPrivateKeys)?,
            root_xpub: Some(hd.root_extended_pub_key()?),
        })
    }

    /// Puts what [`seal_root`](Self::seal_root) gave, and `accounts`, in the place of what this
    /// wallet has, which it returns.
    fn take_root(
        &mut self,
        mut sealed: SealedRoot,
        mut accounts: AccountCollection,
    ) -> Result<(SealedRoot, AccountCollection), CryptoError> {
        let encrypted = self.encrypted_mut()?;
        core::mem::swap(&mut encrypted.secret, &mut sealed.secret);
        core::mem::swap(&mut encrypted.kind, &mut sealed.kind);
        core::mem::swap(&mut encrypted.root_xpub, &mut sealed.root_xpub);
        core::mem::swap(&mut self.accounts, &mut accounts);
        Ok((sealed, accounts))
    }

    /// Encrypts a secret the application keeps outside the wallet, under the wallet's master
    /// key. Only [`open_record`](Self::open_record) of this wallet opens it, under any
    /// passphrase the wallet gets later. `kind` (128 to 255) and `id` are the application's.
    ///
    /// # Errors
    /// `NotEncrypted`; `Locked` or `MixingOnly` unless fully unlocked; `UnsupportedFormat` for
    /// a `kind` below 128 or a secret above [`SealedRecord::MAX_SECRET_LEN`]; `Rng`.
    pub fn seal_record(
        &self,
        kind: u8,
        id: [u8; 32],
        plaintext: &[u8],
    ) -> Result<SealedRecord, CryptoError> {
        let kind = RecordKind::Application(kind);
        self.master_key(SecretUse::General)?.seal(kind, &id, &self.wallet_id, plaintext)
    }

    /// Opens a record of [`seal_record`](Self::seal_record). The caller checks the record's
    /// kind and ID.
    ///
    /// # Errors
    /// `NotEncrypted`; `Locked` or `MixingOnly` when the wallet's secrets may not be used for
    /// `use_`, which the caller states truthfully, as Core's callers do for `IsLocked`;
    /// `UnsupportedFormat` for one of the wallet's own records; `Corrupt`.
    pub fn open_record(
        &self,
        record: &SealedRecord,
        use_: SecretUse,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key = self.master_key(use_)?;
        match record.kind() {
            RecordKind::Application(_) => key.open(record, &self.wallet_id),
            RecordKind::WalletSecret | RecordKind::ImportedKey => {
                Err(CryptoError::UnsupportedFormat)
            }
        }
    }

    fn encrypted(&self) -> Result<&EncryptedWallet, CryptoError> {
        match &self.wallet_type {
            WalletType::Encrypted(encrypted) => Ok(encrypted),
            _ => Err(CryptoError::NotEncrypted),
        }
    }

    fn encrypted_mut(&mut self) -> Result<&mut EncryptedWallet, CryptoError> {
        match &mut self.wallet_type {
            WalletType::Encrypted(encrypted) => Ok(encrypted),
            _ => Err(CryptoError::NotEncrypted),
        }
    }

    fn master_key(&self, use_: SecretUse) -> Result<&MasterKey, CryptoError> {
        let encrypted = self.encrypted()?;
        self.require(use_)?;
        encrypted.unlocked.as_ref().map(|unlocked| &unlocked.key).ok_or(CryptoError::Locked)
    }

    /// Checks the wallet with `key` and unlocks it, or locks it.
    fn unlock_with(&mut self, key: MasterKey, mode: UnlockMode) -> Result<(), CryptoError> {
        self.lock();
        let wallet_type = Box::new(self.check_secrets(&key)?);
        self.encrypted_mut()?.unlocked = Some(Unlocked {
            key,
            wallet_type,
            mode,
        });
        Ok(())
    }

    /// Opens the wallet type and checks the public data against it. Imported keys are only
    /// counted and named here; [`Wallet::imported_signing_key`] checks each when it opens it.
    fn check_secrets(&self, key: &MasterKey) -> Result<WalletType, CryptoError> {
        let encrypted = self.encrypted()?;
        let payload = key.open(&encrypted.secret, &self.wallet_id)?;
        let (wallet_type, sealed) = decode_wallet_secret(&payload)?;
        let root_xpub = wallet_type.root_key().ok().map(|key| key.to_root_extended_pub_key());
        if SecretKind::of(&wallet_type) != Some(encrypted.kind) || root_xpub != encrypted.root_xpub
        {
            return Err(CryptoError::Tampered(TamperKind::RootKey));
        }
        let public = self.public_data(&wallet_type, self.imported.key_ids(), &self.accounts);
        if public.keys != sealed.keys {
            return Err(CryptoError::Tampered(TamperKind::ImportedKeys));
        }
        self.check_own_accounts(&wallet_type, |account| {
            CryptoError::Tampered(TamperKind::Account(account))
        })?;
        if public.settings != sealed.settings {
            return Err(CryptoError::Tampered(TamperKind::Settings));
        }
        Ok(wallet_type)
    }

    fn check_own_accounts(
        &self,
        own: &WalletType,
        error: impl FnOnce(AccountType) -> CryptoError,
    ) -> Result<(), CryptoError> {
        let seed = own.seed(SecretUse::General)?;
        check_accounts(&self.accounts, self.network, own.root_key().ok(), seed.as_deref())
            .map_err(error)
    }

    /// What the wallet's secret says about its public data.
    fn public_data(
        &self,
        wallet_type: &WalletType,
        key_ids: BTreeSet<[u8; 32]>,
        accounts: &AccountCollection,
    ) -> PublicData {
        let has_seed = SecretKind::of(wallet_type).is_some_and(SecretKind::has_seed);
        let given = given_accounts(accounts, wallet_type.root_key().is_ok(), has_seed);
        PublicData {
            keys: record_set_hash(key_ids),
            settings: settings_hash(self.network, self.keeps_id(), given),
        }
    }

    fn seal_wallet_type(
        &self,
        key: &MasterKey,
        wallet_type: &WalletType,
        public: &PublicData,
    ) -> Result<SealedRecord, CryptoError> {
        let payload = encode_wallet_secret(wallet_type, public)?;
        key.seal(RecordKind::WalletSecret, &[0; 32], &self.wallet_id, &payload)
    }

    fn seal_imported(
        &self,
        key: &MasterKey,
        entry: &ImportedEntry,
        secret: &[u8; 32],
    ) -> Result<SealedRecord, CryptoError> {
        let compressed = entry.pubkey().is_some_and(|pubkey| pubkey.compressed);
        let payload = encode_imported_key(secret, compressed);
        key.seal(RecordKind::ImportedKey, &entry.record_id(), &self.wallet_id, payload.as_slice())
    }

    /// Seals the secret key of an entry about to join an encrypted wallet.
    pub(super) fn seal_new(&self, entry: &mut ImportedEntry) -> Result<(), CryptoError> {
        if !matches!(self.wallet_type, WalletType::Encrypted(_)) {
            return Ok(());
        }
        let key = self.master_key(SecretUse::KeyPoolTopUp)?;
        if let Some(ImportedSecret::Plain(secret)) = entry.secret() {
            let sealed = self.seal_imported(key, entry, secret)?;
            if let Some(secret) = entry.secret_mut() {
                *secret = ImportedSecret::Sealed(sealed);
            }
        }
        Ok(())
    }

    /// Seals the wallet type for the imported keys as they will be with `new` and without
    /// `removed`.
    pub(super) fn reseal(
        &self,
        new: &[ImportedEntry],
        removed: Option<[u8; 32]>,
    ) -> Result<SealedRecord, CryptoError> {
        let mut ids = self.imported.key_ids();
        ids.extend(new.iter().map(ImportedEntry::record_id));
        if let Some(removed) = removed {
            ids.remove(&removed);
        }
        self.reseal_as(ids, &self.accounts)
    }

    /// Before an encrypted wallet's accounts become `accounts`: seals the wallet type with them.
    pub(super) fn reseal_accounts(
        &self,
        accounts: &AccountCollection,
    ) -> Result<SealedRecord, CryptoError> {
        self.require(SecretUse::General)?;
        self.reseal_as(self.imported.key_ids(), accounts)
    }

    fn reseal_as(
        &self,
        key_ids: BTreeSet<[u8; 32]>,
        accounts: &AccountCollection,
    ) -> Result<SealedRecord, CryptoError> {
        let key = self.master_key(SecretUse::KeyPoolTopUp)?;
        let wallet_type = self.encrypted()?.open(SecretUse::KeyPoolTopUp)?;
        self.seal_wallet_type(key, wallet_type, &self.public_data(wallet_type, key_ids, accounts))
    }

    pub(super) fn open_sealed_key(
        &self,
        record: &SealedRecord,
        use_: SecretUse,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let payload = self.master_key(use_)?.open(record, &self.wallet_id)?;
        // The record's ID says already which form of the public key it is for.
        decode_imported_key(&payload).map(|(secret, _)| secret)
    }
}

#[derive(Debug)]
struct SealedRoot {
    secret: SealedRecord,
    kind: SecretKind,
    root_xpub: Option<RootExtendedPubKey>,
}

/// What a seedless wallet had in the place of the root key that
/// [`upgrade_to_hd_unlocked`](Wallet::upgrade_to_hd_unlocked) gave it.
#[derive(Debug)]
pub struct ReplacedRoot {
    sealed: SealedRoot,
    accounts: AccountCollection,
    stored_id: bool,
}

#[cfg(test)]
mod tests;
