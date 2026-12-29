//! Keys, addresses and scripts imported into a wallet one by one, outside any account.
//!
//! These follow Dash Core's `importprivkey`, `importpubkey` and `importaddress`. Imported
//! entries have no derivation path. Core citations are to `src/` at v24.0.7.

use core::fmt;
use std::collections::BTreeMap;
#[cfg(feature = "encryption")]
use std::collections::BTreeSet;

use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Network, PrivateKey, PublicKey, ScriptBuf};
use dashcore_hashes::sha256;
use zeroize::{Zeroize, Zeroizing};

use super::{Wallet, WalletType};
use crate::crypto::{CryptoError, SealedRecord, SecretUse};

/// From when an imported entry may have transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportBirth {
    /// Unknown: the whole chain has to be scanned.
    Genesis,
    /// This block height.
    Height(CoreBlockHeight),
    /// This Unix time, in seconds.
    Time(u64),
}

impl ImportBirth {
    /// A birth no later than either. A height and a time do not compare: `Genesis`.
    #[must_use]
    pub fn earliest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Height(a), Self::Height(b)) => Self::Height(a.min(b)),
            (Self::Time(a), Self::Time(b)) => Self::Time(a.min(b)),
            _ => Self::Genesis,
        }
    }
}

/// What the wallet knows about an imported script.
#[derive(Clone)]
pub enum ImportedKind {
    /// Its secret key: the wallet can spend. `pubkey` is compressed or not as the key was
    /// imported, which decides its address.
    PrivateKey {
        /// The public key.
        pubkey: PublicKey,
        /// The secret key.
        secret: ImportedSecret,
    },
    /// Its public key only: watched.
    PublicKey(PublicKey),
    /// The script only: watched.
    Script {
        /// The script behind a P2SH script, when known.
        redeem_script: Option<ScriptBuf>,
    },
}

/// The secret key of an imported key, as the wallet holds it.
#[derive(Clone)]
pub enum ImportedSecret {
    /// In clear, in an unencrypted wallet. In a box, so that a move leaves no copy behind.
    Plain(Box<Zeroizing<[u8; 32]>>),
    /// Encrypted, in an encrypted wallet, also while that is unlocked.
    Sealed(SealedRecord),
}

impl ImportedKind {
    fn pubkey(&self) -> Option<&PublicKey> {
        match self {
            Self::PrivateKey {
                pubkey,
                ..
            }
            | Self::PublicKey(pubkey) => Some(pubkey),
            Self::Script {
                ..
            } => None,
        }
    }
}

/// Wipes a secret key in clear, if any. Everything else is encrypted or public.
impl Zeroize for ImportedKind {
    fn zeroize(&mut self) {
        match self {
            Self::PrivateKey {
                secret: ImportedSecret::Plain(secret),
                ..
            } => secret.zeroize(),
            Self::PrivateKey {
                secret: ImportedSecret::Sealed(_),
                ..
            }
            | Self::PublicKey(_)
            | Self::Script {
                ..
            } => {}
        }
    }
}

/// Shows that a secret key is there, never the key.
impl fmt::Debug for ImportedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateKey {
                pubkey,
                ..
            } => f.debug_struct("PrivateKey").field("pubkey", pubkey).finish_non_exhaustive(),
            Self::PublicKey(pubkey) => f.debug_tuple("PublicKey").field(pubkey).finish(),
            Self::Script {
                redeem_script,
            } => f.debug_struct("Script").field("redeem_script", redeem_script).finish(),
        }
    }
}

/// One imported key, address or script.
#[derive(Debug, Clone)]
pub struct ImportedEntry {
    /// The script this entry is stored under. For a key it is the P2PKH script; the entry also
    /// owns the P2PK script of the same key.
    pub script_pubkey: ScriptBuf,
    /// What the wallet knows about it.
    pub kind: ImportedKind,
    /// The label given at import.
    pub label: Option<String>,
    /// From when it may have transactions.
    pub birth: ImportBirth,
}

impl ImportedEntry {
    pub(super) fn private_key(
        pubkey: PublicKey,
        secret: Zeroizing<[u8; 32]>,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Self {
        let kind = ImportedKind::PrivateKey {
            pubkey,
            secret: ImportedSecret::Plain(Box::new(secret)),
        };
        Self {
            kind,
            ..Self::public_key(pubkey, label, birth)
        }
    }

    pub(super) fn public_key(pubkey: PublicKey, label: Option<String>, birth: ImportBirth) -> Self {
        Self {
            script_pubkey: ScriptBuf::new_p2pkh(&pubkey.pubkey_hash()),
            kind: ImportedKind::PublicKey(pubkey),
            label,
            birth,
        }
    }

    pub(super) fn script(
        script_pubkey: ScriptBuf,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Self {
        Self {
            script_pubkey,
            kind: ImportedKind::Script {
                redeem_script: None,
            },
            label,
            birth,
        }
    }

    /// The P2SH script that pays to `redeem_script`.
    pub(super) fn p2sh(
        redeem_script: ScriptBuf,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Self {
        Self {
            script_pubkey: ScriptBuf::new_p2sh(&redeem_script.script_hash()),
            kind: ImportedKind::Script {
                redeem_script: Some(redeem_script),
            },
            label,
            birth,
        }
    }

    /// Its public key, when known: compressed or not as it was imported.
    pub fn pubkey(&self) -> Option<&PublicKey> {
        self.kind.pubkey()
    }

    /// Whether the wallet holds the secret key.
    pub fn is_spendable(&self) -> bool {
        matches!(self.kind, ImportedKind::PrivateKey { .. })
    }

    #[cfg(feature = "bincode")]
    pub(super) fn secret(&self) -> Option<&ImportedSecret> {
        match &self.kind {
            ImportedKind::PrivateKey {
                secret,
                ..
            } => Some(secret),
            ImportedKind::PublicKey(_)
            | ImportedKind::Script {
                ..
            } => None,
        }
    }

    #[cfg(feature = "bincode")]
    pub(super) fn secret_mut(&mut self) -> Option<&mut ImportedSecret> {
        match &mut self.kind {
            ImportedKind::PrivateKey {
                secret,
                ..
            } => Some(secret),
            ImportedKind::PublicKey(_)
            | ImportedKind::Script {
                ..
            } => None,
        }
    }

    /// The ID its secret key is sealed under.
    pub(super) fn record_id(&self) -> [u8; 32] {
        sha256::Hash::hash(self.script_pubkey.as_bytes()).to_byte_array()
    }

    /// The P2PK script of a key entry. Core makes it the wallet's together with the P2PKH
    /// script (`wallet/scriptpubkeyman.cpp`, `ImportPubKeys` and `IsMineInner`).
    fn p2pk(&self) -> Option<ScriptBuf> {
        self.pubkey().map(ScriptBuf::new_p2pk)
    }
}

/// What an import changed. Everything but `AlreadyPresent` has to be saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    /// A new entry.
    Added,
    /// A watched entry got its secret key.
    UpgradedToSpendable,
    /// The entry learned something else: its public key or redeem script, its first label, or
    /// an earlier birth, for which the chain has to be scanned again.
    Updated,
    /// The wallet knew all of it already. An existing label is never replaced.
    AlreadyPresent,
}

/// Why an import was refused. The wallet is unchanged.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportError {
    /// Core -4: the wallet cannot hold secret keys.
    #[error("cannot import secret keys into a wallet without them")]
    PrivateKeysDisabled,
    /// Core -5: the key or address belongs to another network.
    #[error("key or address of another network")]
    WrongNetwork,
    /// Core -13.
    #[error(transparent)]
    Locked(#[from] CryptoError),
}

/// Every imported entry of a wallet. Changed only through [`Wallet`].
#[derive(Clone, Default)]
pub struct ImportedKeys {
    entries: BTreeMap<ScriptBuf, ImportedEntry>,
    /// The P2PK script of each key entry, to the script the entry is stored under.
    aliases: BTreeMap<ScriptBuf, ScriptBuf>,
}

impl ImportedKeys {
    /// The entry that owns `script`. A key owns its P2PK script even when that script was also
    /// imported on its own.
    pub fn get(&self, script: &ScriptBuf) -> Option<&ImportedEntry> {
        self.entries.get(self.aliases.get(script).unwrap_or(script))
    }

    /// Every entry, ordered by script.
    pub fn entries(&self) -> impl Iterator<Item = &ImportedEntry> {
        self.entries.values()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing was imported.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every script the wallet can spend from with an imported key, P2PK scripts included.
    pub fn spendable_scripts(&self) -> impl Iterator<Item = &ScriptBuf> {
        self.scripts(true)
    }

    /// Every script the wallet only watches, P2PK scripts of watched public keys included.
    pub fn watch_only_scripts(&self) -> impl Iterator<Item = &ScriptBuf> {
        self.scripts(false)
    }

    fn scripts(&self, spendable: bool) -> impl Iterator<Item = &ScriptBuf> {
        let own = self.entries.keys().filter(|script| !self.aliases.contains_key(*script));
        own.chain(self.aliases.keys())
            .filter(move |script| self.get(script).is_some_and(|e| e.is_spendable() == spendable))
    }

    /// A birth no later than any entry's; `None` without entries.
    pub fn earliest_birth(&self) -> Option<ImportBirth> {
        self.entries().map(|entry| entry.birth).reduce(ImportBirth::earliest)
    }

    /// Adds `new`, or adds what it knows to the entry that owns its script. An existing label
    /// stays, and the earlier birth.
    fn merge(&mut self, mut new: ImportedEntry) -> ImportOutcome {
        use ImportedKind::{PrivateKey, PublicKey, Script};

        let owner = self.aliases.get(&new.script_pubkey).unwrap_or(&new.script_pubkey);
        let Some(old) = self.entries.get_mut(owner) else {
            self.insert(new);
            return ImportOutcome::Added;
        };
        let birth = old.birth.earliest(new.birth);
        let learned = birth != old.birth || (old.label.is_none() && new.label.is_some());
        old.birth = birth;
        old.label = old.label.take().or(new.label.take());
        let outcome = match (&old.kind, &new.kind) {
            (
                PublicKey(_)
                | Script {
                    ..
                },
                PrivateKey {
                    ..
                },
            ) => ImportOutcome::UpgradedToSpendable,
            (
                Script {
                    ..
                },
                PublicKey(_),
            )
            | (
                Script {
                    redeem_script: None,
                },
                Script {
                    redeem_script: Some(_),
                },
            ) => ImportOutcome::Updated,
            (
                PrivateKey {
                    ..
                },
                _,
            )
            | (
                PublicKey(_),
                PublicKey(_)
                | Script {
                    ..
                },
            )
            | (
                Script {
                    ..
                },
                Script {
                    ..
                },
            ) => {
                return if learned {
                    ImportOutcome::Updated
                } else {
                    ImportOutcome::AlreadyPresent
                };
            }
        };
        let label = old.label.take();
        self.insert(ImportedEntry {
            label,
            birth,
            ..new
        });
        outcome
    }

    fn insert(&mut self, entry: ImportedEntry) {
        if let Some(p2pk) = entry.p2pk() {
            self.aliases.insert(p2pk, entry.script_pubkey.clone());
        }
        self.entries.insert(entry.script_pubkey.clone(), entry);
    }

    /// Adds a stored entry; `false` when there is one under its script already.
    #[cfg(feature = "bincode")]
    pub(super) fn load(&mut self, entry: ImportedEntry) -> bool {
        let new = !self.entries.contains_key(&entry.script_pubkey);
        if new {
            self.insert(entry);
        }
        new
    }

    fn remove(&mut self, script: &ScriptBuf) -> bool {
        let owner = self.aliases.get(script).unwrap_or(script).clone();
        let Some(entry) = self.entries.remove(&owner) else {
            return false;
        };
        if let Some(p2pk) = entry.p2pk() {
            self.aliases.remove(&p2pk);
        }
        true
    }

    /// The record ID of every key the wallet can spend with.
    #[cfg(feature = "encryption")]
    pub(super) fn key_ids(&self) -> BTreeSet<[u8; 32]> {
        self.entries().filter(|e| e.is_spendable()).map(ImportedEntry::record_id).collect()
    }

    /// Replaces every secret key, in the order of [`entries`](Self::entries).
    #[cfg(feature = "encryption")]
    pub(super) fn replace_secrets(&mut self, sealed: Vec<SealedRecord>) {
        let secrets = self.entries.values_mut().filter_map(ImportedEntry::secret_mut);
        for (secret, sealed) in secrets.zip(sealed) {
            *secret = ImportedSecret::Sealed(sealed);
        }
    }

    /// Replaces every sealed key by what `open` gives, in clear. An entry that does not get the
    /// key of its public key is watched from then on; the scripts of these are returned.
    #[cfg(feature = "encryption")]
    pub(super) fn open_secrets(
        &mut self,
        open: impl Fn(&SealedRecord) -> Option<Zeroizing<[u8; 32]>>,
    ) -> Vec<ScriptBuf> {
        let mut lost = Vec::new();
        for entry in self.entries.values_mut() {
            if let ImportedKind::PrivateKey {
                pubkey,
                secret,
            } = &mut entry.kind
            {
                let opened = match &*secret {
                    ImportedSecret::Sealed(record) => open(record),
                    ImportedSecret::Plain(key) => Some(Zeroizing::clone(key)),
                };
                match opened.filter(|opened| is_key_of(opened, pubkey)) {
                    Some(opened) => *secret = ImportedSecret::Plain(Box::new(opened)),
                    None => {
                        entry.kind = ImportedKind::PublicKey(*pubkey);
                        lost.push(entry.script_pubkey.clone());
                    }
                }
            }
        }
        lost
    }

    /// Turns every key into a watched public key, wiping the secrets.
    pub(super) fn drop_secrets(&mut self) {
        for entry in self.entries.values_mut() {
            if let ImportedKind::PrivateKey {
                pubkey,
                ..
            } = entry.kind
            {
                entry.kind = ImportedKind::PublicKey(pubkey);
            }
        }
    }
}

/// Wipes the secret keys; the public part stays.
impl Zeroize for ImportedKeys {
    fn zeroize(&mut self) {
        self.entries.values_mut().for_each(|entry| entry.kind.zeroize());
    }
}

impl fmt::Debug for ImportedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.entries()).finish()
    }
}

/// serde has no form for what it is asked to write here: the wallet file has.
#[cfg(feature = "serde")]
pub(super) fn refuse_serde<T, S: serde::Serializer>(_: &T, _: S) -> Result<S::Ok, S::Error> {
    Err(serde::ser::Error::custom("this wallet needs the versioned wallet file (Wallet::to_bytes)"))
}

fn is_key_of(secret: &[u8; 32], pubkey: &PublicKey) -> bool {
    dashcore::ecdsa::EcdsaSecretKey::from_bytes(secret)
        .is_ok_and(|key| key.public_key() == pubkey.inner)
}

/// Whether both use the same address and key prefixes, which every test network shares.
fn same_prefixes(a: Network, b: Network) -> bool {
    (a == Network::Mainnet) == (b == Network::Mainnet)
}

impl Wallet {
    /// The keys, addresses and scripts imported into this wallet.
    pub fn imported(&self) -> &ImportedKeys {
        &self.imported
    }

    /// Core's `importprivkey`: the wallet can spend what pays the key's P2PKH address, for the
    /// encoding `key.compressed` names, or its P2PK script.
    ///
    /// Scanning the chain from `birth` and saving the wallet are the caller's. In an encrypted
    /// wallet the change is in the core part too (`WalletParts`): save both at once.
    ///
    /// # Errors
    /// `PrivateKeysDisabled` for a watch-only or external-signable wallet; `Locked` unless an
    /// encrypted wallet is fully unlocked; `WrongNetwork`.
    pub fn import_private_key(
        &mut self,
        key: &PrivateKey,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Result<ImportOutcome, ImportError> {
        Ok(self.import_private_keys([(key.clone(), label, birth)])?[0])
    }

    /// Imports many keys as [`import_private_key`](Self::import_private_key) does: all of them,
    /// or none on an error. The outcomes are in the order of `items`.
    pub fn import_private_keys(
        &mut self,
        items: impl IntoIterator<Item = (PrivateKey, Option<String>, ImportBirth)>,
    ) -> Result<Vec<ImportOutcome>, ImportError> {
        self.import_keys(items, SecretUse::General)
    }

    /// [`import_private_keys`](Self::import_private_keys) for keys the wallet has just made for its
    /// key pool. As in Core (`wallet/scriptpubkeyman.cpp`, `TopUpInner`), a wallet that is
    /// unlocked for mixing only takes them too.
    pub fn import_pool_keys(
        &mut self,
        items: impl IntoIterator<Item = (PrivateKey, Option<String>, ImportBirth)>,
    ) -> Result<Vec<ImportOutcome>, ImportError> {
        self.import_keys(items, SecretUse::KeyPoolTopUp)
    }

    fn import_keys(
        &mut self,
        items: impl IntoIterator<Item = (PrivateKey, Option<String>, ImportBirth)>,
        use_: SecretUse,
    ) -> Result<Vec<ImportOutcome>, ImportError> {
        if matches!(self.wallet_type, WalletType::WatchOnly | WalletType::ExternalSignable) {
            return Err(ImportError::PrivateKeysDisabled);
        }
        self.require(use_)?;
        let mut entries = Vec::new();
        for (key, label, birth) in items {
            if !same_prefixes(key.network, self.network) {
                return Err(ImportError::WrongNetwork);
            }
            let secret = key.inner.to_bytes();
            #[cfg_attr(not(feature = "encryption"), allow(unused_mut))]
            let mut entry = ImportedEntry::private_key(key.public_key(), secret, label, birth);
            #[cfg(feature = "encryption")]
            self.seal_new(&mut entry)?;
            entries.push(entry);
        }
        let wallet_secret = self.reseal_for(&entries, None, use_)?;
        let outcomes = entries.into_iter().map(|entry| self.imported.merge(entry)).collect();
        self.store_wallet_secret(wallet_secret);
        Ok(outcomes)
    }

    /// Core's `importpubkey`: watches the key's P2PKH address and P2PK script.
    pub fn import_public_key(
        &mut self,
        key: PublicKey,
        label: Option<String>,
        birth: ImportBirth,
    ) -> ImportOutcome {
        self.imported.merge(ImportedEntry::public_key(key, label, birth))
    }

    /// Core's `importaddress` with an address: watches it.
    ///
    /// # Errors
    /// `WrongNetwork`.
    pub fn import_address(
        &mut self,
        address: &Address,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Result<ImportOutcome, ImportError> {
        if !address.as_unchecked().is_valid_for_network(self.network) {
            return Err(ImportError::WrongNetwork);
        }
        Ok(self.imported.merge(ImportedEntry::script(address.script_pubkey(), label, birth)))
    }

    /// Core's `importaddress` with a script: watches the script itself and, with `p2sh`, also
    /// the P2SH script that pays to it. Returns each watched script with its outcome.
    pub fn import_raw_script(
        &mut self,
        script: ScriptBuf,
        p2sh: bool,
        label: Option<String>,
        birth: ImportBirth,
    ) -> Vec<(ScriptBuf, ImportOutcome)> {
        let mut entries = vec![ImportedEntry::script(script.clone(), label.clone(), birth)];
        if p2sh {
            entries.push(ImportedEntry::p2sh(script, label, birth));
        }
        entries
            .into_iter()
            .map(|entry| (entry.script_pubkey.clone(), self.imported.merge(entry)))
            .collect()
    }

    /// The secret key for an imported key's P2PKH or P2PK script; `None` when the wallet holds
    /// none for `script`. The entry's public key says whether to use the compressed form.
    ///
    /// # Errors
    /// `Locked` or `MixingOnly` when the wallet's secrets may not be used for `use_`;
    /// `Corrupt` when the stored secret key is not the one of the stored public key.
    pub fn imported_signing_key(
        &self,
        script: &ScriptBuf,
        use_: SecretUse,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, CryptoError> {
        self.require(use_)?;
        let Some(ImportedKind::PrivateKey {
            pubkey,
            secret,
        }) = self.imported.get(script).map(|entry| &entry.kind)
        else {
            return Ok(None);
        };
        let secret = match secret {
            ImportedSecret::Plain(secret) => Zeroizing::clone(secret),
            #[cfg(feature = "encryption")]
            ImportedSecret::Sealed(record) => self.open_sealed_key(record, use_)?,
            #[cfg(not(feature = "encryption"))]
            ImportedSecret::Sealed(_) => return Err(CryptoError::Locked),
        };
        if !is_key_of(&secret, pubkey) {
            return Err(CryptoError::Corrupt);
        }
        Ok(Some(secret))
    }

    /// Forgets the entry that owns `script`, wiping its secret key. `false` when there is none.
    ///
    /// # Errors
    /// `Locked` for a secret key of an encrypted wallet that is not fully unlocked.
    pub fn remove_imported(&mut self, script: &ScriptBuf) -> Result<bool, ImportError> {
        self.remove(script, SecretUse::General)
    }

    /// [`remove_imported`](Self::remove_imported) for a key that
    /// [`import_pool_keys`](Self::import_pool_keys) gave, also while the wallet is unlocked for
    /// mixing only.
    pub fn remove_pool_key(&mut self, script: &ScriptBuf) -> Result<bool, ImportError> {
        self.remove(script, SecretUse::KeyPoolTopUp)
    }

    fn remove(&mut self, script: &ScriptBuf, use_: SecretUse) -> Result<bool, ImportError> {
        let removed = self.imported.get(script).filter(|entry| entry.is_spendable());
        if let Some(id) = removed.map(ImportedEntry::record_id) {
            let wallet_secret = self.reseal_for(&[], Some(id), use_)?;
            self.store_wallet_secret(wallet_secret);
        }
        Ok(self.imported.remove(script))
    }

    /// Before the secret keys of an encrypted wallet change: seals the wallet type together with
    /// which keys there will be. `None` for an unencrypted wallet. This is the last step that can
    /// fail, and the wallet does not change yet.
    fn reseal_for(
        &self,
        new: &[ImportedEntry],
        removed: Option<[u8; 32]>,
        use_: SecretUse,
    ) -> Result<Option<SealedRecord>, CryptoError> {
        if !matches!(self.wallet_type, WalletType::Encrypted(_)) {
            return Ok(None);
        }
        self.require(use_)?;
        #[cfg(feature = "encryption")]
        return self.reseal(new, removed).map(Some);
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (new, removed);
            Err(CryptoError::Locked)
        }
    }

    pub(super) fn store_wallet_secret(&mut self, secret: Option<SealedRecord>) {
        if let (WalletType::Encrypted(encrypted), Some(secret)) = (&mut self.wallet_type, secret) {
            encrypted.secret = secret;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountCollection;
    use crate::bip32::ChildIndex;
    use crate::mnemonic::MnemonicCompat;
    use crate::wallet::file::{EntryPart, EntrySecret, WalletParts};
    use crate::wallet::initialization::{UpgradeError, WalletAccountCreationOptions};
    use crate::{Error, Passphrase};

    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const ID: [u8; 32] = [0x1D; 32];

    fn key(byte: u8) -> PrivateKey {
        PrivateKey::from_byte_array(&[byte; 32], Network::Testnet).unwrap()
    }

    fn uncompressed(byte: u8) -> PrivateKey {
        PrivateKey {
            compressed: false,
            ..key(byte)
        }
    }

    fn p2pkh(key: &PrivateKey) -> ScriptBuf {
        ScriptBuf::new_p2pkh(&key.public_key().pubkey_hash())
    }

    fn p2pk(key: &PrivateKey) -> ScriptBuf {
        ScriptBuf::new_p2pk(&key.public_key())
    }

    fn watched(byte: u8) -> Address {
        Address::p2pkh(&key(byte).public_key(), Network::Testnet)
    }

    fn seedless() -> Wallet {
        Wallet::new_seedless_with_id(Network::Testnet, ID)
    }

    fn hd() -> Wallet {
        Wallet::from_phrase(
            PHRASE,
            Passphrase::new(Vec::new()),
            MnemonicCompat::Bip39,
            Network::Testnet,
            WalletAccountCreationOptions::Default,
        )
        .unwrap()
    }

    fn watch_only() -> Wallet {
        Wallet::new_watch_only(Network::Testnet, ID, AccountCollection::default())
    }

    /// One entry of every kind.
    fn filled(mut wallet: Wallet) -> Wallet {
        wallet.import_private_key(&key(1), Some("one".into()), ImportBirth::Height(7)).unwrap();
        wallet.import_private_key(&uncompressed(1), None, ImportBirth::Genesis).unwrap();
        fill_watched(wallet)
    }

    fn fill_watched(mut wallet: Wallet) -> Wallet {
        let time = ImportBirth::Time(1_700_000_000);
        wallet.import_public_key(key(2).public_key(), Some(String::new()), time);
        wallet.import_public_key(uncompressed(2).public_key(), None, time);
        wallet.import_address(&watched(3), None, ImportBirth::Genesis).unwrap();
        wallet.import_raw_script(p2pk(&key(4)), true, Some("raw".into()), ImportBirth::Genesis);
        wallet.import_raw_script(ScriptBuf::new(), false, None, ImportBirth::Genesis);
        wallet
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn signing_key(wallet: &Wallet, script: &ScriptBuf) -> Option<[u8; 32]> {
        wallet.imported_signing_key(script, SecretUse::General).unwrap().map(|secret| *secret)
    }

    #[test]
    fn a_key_owns_its_address_and_p2pk_script() {
        for key in [key(1), uncompressed(1)] {
            let mut wallet = seedless();
            let outcome = wallet.import_private_key(&key, None, ImportBirth::Genesis);
            assert_eq!(outcome, Ok(ImportOutcome::Added));
            for script in [p2pkh(&key), p2pk(&key)] {
                assert!(wallet.imported().get(&script).unwrap().is_spendable());
                assert_eq!(signing_key(&wallet, &script), Some([1; 32]));
            }
            let mut other = key.clone();
            other.compressed = !key.compressed;
            assert_eq!(signing_key(&wallet, &p2pkh(&other)), None);
            assert_eq!(wallet.imported().spendable_scripts().count(), 2);
            assert_eq!(wallet.imported().watch_only_scripts().count(), 0);
        }
    }

    #[test]
    fn importing_again_adds_only_what_is_new() {
        use ImportOutcome::{Added, AlreadyPresent, Updated, UpgradedToSpendable};

        let mut wallet = seedless();
        let address = Address::p2pkh(&key(1).public_key(), Network::Testnet);
        let label = |text: &str| Some(text.to_string());
        let height = ImportBirth::Height;
        let watch = |wallet: &mut Wallet| {
            wallet.import_address(&address, label("address"), height(20)).unwrap()
        };
        let public = |wallet: &mut Wallet| {
            wallet.import_public_key(key(1).public_key(), label("public"), height(10))
        };
        let secret = |wallet: &mut Wallet| {
            wallet.import_private_key(&key(1), label("secret"), height(30)).unwrap()
        };
        assert_eq!(watch(&mut wallet), Added);
        assert_eq!(watch(&mut wallet), AlreadyPresent);
        assert!(wallet.imported().get(&p2pk(&key(1))).is_none());
        assert_eq!(public(&mut wallet), Updated);
        assert_eq!((watch(&mut wallet), public(&mut wallet)), (AlreadyPresent, AlreadyPresent));
        assert_eq!(wallet.imported().watch_only_scripts().count(), 2);
        assert_eq!(secret(&mut wallet), UpgradedToSpendable);
        assert_eq!(watch(&mut wallet), AlreadyPresent);
        assert_eq!(public(&mut wallet), AlreadyPresent);
        assert_eq!(secret(&mut wallet), AlreadyPresent);

        assert_eq!(wallet.imported().len(), 1);
        let entry = wallet.imported().get(&p2pkh(&key(1))).unwrap();
        assert_eq!((entry.label.as_deref(), entry.birth), (Some("address"), height(10)));

        // What a known key can still learn, once.
        let again = |wallet: &mut Wallet, text: Option<&str>, birth| {
            let label = text.map(String::from);
            let outcome = wallet.import_private_key(&key(3), label, birth).unwrap();
            let entry = wallet.imported().get(&p2pkh(&key(3))).unwrap();
            assert!(entry.is_spendable());
            (outcome, entry.label.clone(), entry.birth)
        };
        for (text, birth, want, stored) in [
            (None, height(9), Added, (None, height(9))),
            (Some("first"), height(9), Updated, (label("first"), height(9))),
            (Some("second"), height(12), AlreadyPresent, (label("first"), height(9))),
            (None, height(5), Updated, (label("first"), height(5))),
            (None, ImportBirth::Genesis, Updated, (label("first"), ImportBirth::Genesis)),
        ] {
            let (outcome, label, birth) = again(&mut wallet, text, birth);
            assert_eq!((outcome, (label, birth)), (want, stored));
        }
        // The same for a watched address, then for a public key.
        let watch = |wallet: &mut Wallet, birth| {
            wallet.import_address(&watched(4), None, height(birth)).unwrap()
        };
        let public = |wallet: &mut Wallet, birth| {
            wallet.import_public_key(key(4).public_key(), label("late"), height(birth))
        };
        assert_eq!(
            [9, 8, 8].map(|birth| watch(&mut wallet, birth)),
            [Added, Updated, AlreadyPresent]
        );
        assert_eq!(
            [9, 7, 7].map(|birth| public(&mut wallet, birth)),
            [Updated, Updated, AlreadyPresent]
        );
        assert_eq!([7, 6].map(|birth| watch(&mut wallet, birth)), [AlreadyPresent, Updated]);
        let entry = wallet.imported().get(&p2pkh(&key(4))).unwrap();
        assert_eq!((entry.label.as_deref(), entry.birth), (Some("late"), height(6)));

        // A P2SH address, then the script behind it.
        let redeem = p2pk(&key(2));
        let wrapped = ScriptBuf::new_p2sh(&redeem.script_hash());
        let address = Address::from_script(&wrapped, Network::Testnet).unwrap();
        assert_eq!(wallet.import_address(&address, None, height(1)), Ok(Added));
        let raw =
            |wallet: &mut Wallet| wallet.import_raw_script(redeem.clone(), true, None, height(1));
        assert_eq!(raw(&mut wallet), [(redeem.clone(), Added), (wrapped.clone(), Updated)]);
        assert_eq!(raw(&mut wallet), [(redeem.clone(), AlreadyPresent), (wrapped, AlreadyPresent)]);
    }

    /// A P2PK script imported on its own first: the key takes it over, and its own entry stays.
    #[test]
    fn a_key_takes_over_its_p2pk_script() {
        let mut wallet = seedless();
        let script = p2pk(&key(1));
        wallet.import_raw_script(script.clone(), false, None, ImportBirth::Genesis);
        assert!(!wallet.imported().get(&script).unwrap().is_spendable());
        wallet.import_private_key(&key(1), None, ImportBirth::Genesis).unwrap();
        assert!(wallet.imported().get(&script).unwrap().is_spendable());
        assert_eq!(wallet.imported().len(), 2);
        assert_eq!(wallet.imported().spendable_scripts().count(), 2);
        assert_eq!(wallet.imported().watch_only_scripts().count(), 0);

        let restored = Wallet::from_bytes(&wallet.to_bytes().unwrap()).unwrap();
        assert!(restored.imported().get(&script).unwrap().is_spendable());

        assert_eq!(wallet.remove_imported(&script), Ok(true));
        assert!(!wallet.imported().get(&script).unwrap().is_spendable());
        assert_eq!(wallet.remove_imported(&script), Ok(true));
        assert_eq!(wallet.remove_imported(&script), Ok(false));
        assert!(wallet.imported().is_empty());
    }

    #[test]
    fn births() {
        use ImportBirth::{Genesis, Height, Time};

        for (a, b, want) in [
            (Height(3), Height(2), Height(2)),
            (Time(3), Time(2), Time(2)),
            (Genesis, Height(9), Genesis),
            (Height(3), Time(2), Genesis),
        ] {
            assert_eq!((a.earliest(b), b.earliest(a)), (want, want));
        }
        assert_eq!(seedless().imported().earliest_birth(), None);
    }

    #[test]
    fn wallets_without_secret_keys_only_watch() {
        let external =
            Wallet::new_external_signable(Network::Testnet, ID, AccountCollection::default());
        for mut wallet in [watch_only(), external] {
            let refused = wallet.import_private_key(&key(1), None, ImportBirth::Genesis);
            assert_eq!(refused, Err(ImportError::PrivateKeysDisabled));
            assert!(wallet.imported().is_empty());
            let wallet = fill_watched(wallet);
            assert_eq!(wallet.imported().spendable_scripts().count(), 0);
            let bytes = wallet.to_bytes().unwrap();
            assert_eq!(Wallet::from_bytes(&bytes).unwrap().to_bytes().unwrap(), bytes);
        }
    }

    #[test]
    fn a_batch_is_all_or_nothing() {
        let item = |key| (key, None, ImportBirth::Genesis);
        let mainnet = PrivateKey {
            network: Network::Mainnet,
            ..key(3)
        };
        let mut wallet = seedless();
        let refused = wallet.import_private_keys([item(key(1)), item(mainnet)]);
        assert_eq!(refused, Err(ImportError::WrongNetwork));
        assert!(wallet.imported().is_empty());
        let outcomes = wallet.import_private_keys([key(1), key(2), key(1)].map(item)).unwrap();
        use ImportOutcome::{Added, AlreadyPresent};
        assert_eq!(outcomes, [Added, Added, AlreadyPresent]);

        let address = Address::p2pkh(&key(5).public_key(), Network::Mainnet);
        let refused = wallet.import_address(&address, None, ImportBirth::Genesis);
        assert_eq!(refused, Err(ImportError::WrongNetwork));
        // Test networks share their prefixes, so Core cannot tell their keys apart.
        let mut regtest = Wallet::new_seedless_with_id(Network::Regtest, ID);
        assert!(regtest.import_private_key(&key(1), None, ImportBirth::Genesis).is_ok());
    }

    #[test]
    fn wallets_round_trip_whole_and_in_parts() {
        for wallet in [
            seedless(),
            watch_only(),
            hd(),
            filled(seedless()),
            fill_watched(watch_only()),
            filled(hd()),
        ] {
            let bytes = wallet.to_bytes().unwrap();
            assert_eq!(wallet.backup().unwrap(), bytes);

            let mut parts = wallet.to_parts().unwrap();
            parts.entries.reverse();
            for restored in
                [Wallet::from_bytes(&bytes).unwrap(), Wallet::from_parts(parts).unwrap()]
            {
                assert_eq!(restored.to_bytes().unwrap(), bytes);
                assert_eq!(restored.compute_wallet_id(), wallet.wallet_id);
                assert_eq!(format!("{restored:?}"), format!("{wallet:?}"));
                for script in wallet.imported().spendable_scripts() {
                    assert_eq!(signing_key(&restored, script), signing_key(&wallet, script));
                }
            }
        }
    }

    /// An import into an unencrypted wallet changes its own part and nothing else.
    #[test]
    fn an_import_leaves_the_other_parts_alone() {
        let mut wallet = filled(hd());
        let public = |wallet: &Wallet| -> Vec<_> {
            wallet.to_parts().unwrap().entries.into_iter().map(|e| (e.script, e.public)).collect()
        };
        let (core, before) = (wallet.core_part().unwrap(), public(&wallet));
        wallet.import_private_key(&key(9), None, ImportBirth::Genesis).unwrap();
        assert_eq!(wallet.core_part().unwrap(), core);
        let part = wallet.entry_part(&p2pk(&key(9))).unwrap().unwrap();
        assert_eq!(part.script, p2pkh(&key(9)));
        let mut after = public(&wallet);
        after.retain(|(script, _)| *script != part.script);
        assert_eq!(after, before);
        assert!(wallet.entry_part(&p2pk(&key(8))).unwrap().is_none());
        // The core part alone is the wallet without its imports.
        assert_eq!(
            Wallet::from_bytes(&core).unwrap().to_bytes().unwrap(),
            hd().to_bytes().unwrap()
        );
    }

    #[test]
    fn mismatched_parts_are_refused() {
        let wallet = filled(seedless());
        let refused = |change: &dyn Fn(&mut WalletParts)| {
            let mut parts = wallet.to_parts().unwrap();
            change(&mut parts);
            matches!(Wallet::from_parts(parts), Err(Error::Serialization(_)))
        };
        let spendable = |parts: &WalletParts| {
            let is_key = |e: &EntryPart| matches!(e.secret, EntrySecret::Plain(_));
            parts.entries.iter().position(is_key).unwrap()
        };
        assert!(!refused(&|_| {}));
        assert!(refused(&|parts| {
            let at = spendable(parts);
            parts.entries[at].secret = EntrySecret::None;
        }));
        assert!(refused(&|parts| {
            let watched =
                parts.entries.iter_mut().find(|e| matches!(e.secret, EntrySecret::None)).unwrap();
            watched.secret = EntrySecret::Plain(Box::new(Zeroizing::new([1; 32])));
        }));
        assert!(refused(&|parts| {
            let other = parts.entries[1].script.clone();
            parts.entries[0].script = other;
        }));
        assert!(refused(&|parts| parts.entries[0].public.push(0)));
        assert!(refused(&|parts| {
            let at = spendable(parts);
            let twice = wallet.entry_part(&parts.entries[at].script).unwrap().unwrap();
            parts.entries.push(twice);
        }));
        assert!(refused(&|parts| parts.core = wallet.to_bytes().unwrap()));
        assert!(refused(&|parts| parts.core = watch_only().core_part().unwrap()));
        assert!(refused(&|parts| {
            parts.core = bincode::encode_to_vec(hd(), bincode::config::standard()).unwrap()
        }));
    }

    /// Every truncation and every changed bit of a file either fails or reads back to exactly
    /// the bytes that were read.
    #[test]
    fn damaged_files_never_read_as_something_else() {
        let good = filled(seedless()).to_bytes().unwrap();
        for len in 0..good.len() {
            assert!(Wallet::from_bytes(&good[..len]).is_err(), "{len} bytes");
        }
        for at in 0..good.len() {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                if let Ok(wallet) = Wallet::from_bytes(&bad) {
                    assert_eq!(wallet.to_bytes().unwrap(), bad, "byte {at} bit {bit}");
                }
            }
        }
    }

    #[test]
    fn a_secret_of_another_key_is_found_on_use() {
        let mut parts = filled(seedless()).to_parts().unwrap();
        let script = p2pkh(&key(1));
        let entry = parts.entries.iter_mut().find(|e| e.script == script).unwrap();
        entry.secret = EntrySecret::Plain(Box::new(Zeroizing::new([2; 32])));
        let wallet = Wallet::from_parts(parts).unwrap();
        let refused = wallet.imported_signing_key(&script, SecretUse::General);
        assert_eq!(refused, Err(CryptoError::Corrupt));
    }

    #[test]
    fn copies_without_secrets_drop_imported_ones() {
        let mut external = filled(hd());
        external.downgrade_to_external_signable();
        for wallet in [filled(hd()).to_watch_only(), external] {
            assert_eq!(wallet.imported().spendable_scripts().count(), 0);
            assert_eq!(wallet.imported().len(), filled(hd()).imported().len());
            assert_eq!(signing_key(&wallet, &p2pkh(&key(1))), None);
            assert!(wallet.imported().get(&p2pk(&key(1))).is_some());
            let bytes = wallet.to_bytes().unwrap();
            assert!(!bytes.windows(32).any(|w| w == [1; 32]));
            assert!(Wallet::from_bytes(&bytes).is_ok());
        }
    }

    #[test]
    fn secrets_are_wiped_and_never_shown() {
        let mut wallet = seedless();
        let secret: [u8; 32] = core::array::from_fn(|i| 0xA0 + i as u8);
        for compressed in [true, false] {
            let mut key = PrivateKey::from_byte_array(&secret, Network::Testnet).unwrap();
            key.compressed = compressed;
            wallet.import_private_key(&key, None, ImportBirth::Genesis).unwrap();
            for shown in [format!("{wallet:?}"), format!("{wallet:#?}")] {
                assert!(!shown.contains(&hex(&secret[..8])), "{shown}");
                assert!(!shown.contains(&key.to_wif()), "{shown}");
                assert!(!shown.replace(char::is_whitespace, "").contains("160,161"), "{shown}");
            }
        }
        wallet.zeroize();
        assert_eq!(wallet.imported().len(), 2);
        for entry in wallet.imported().entries() {
            let Some(ImportedSecret::Plain(secret)) = entry.secret() else {
                panic!("kind");
            };
            assert_eq!(***secret, [0; 32]);
        }
    }

    #[test]
    fn a_seedless_wallet_has_no_root_key() {
        let mut wallet = seedless();
        assert!(wallet.can_sign());
        assert!(!wallet.has_seed() && !wallet.has_mnemonic() && !wallet.is_watch_only());
        assert_eq!(wallet.wallet_seed_bytes().map(|seed| *seed), None);
        assert!(matches!(wallet.root_extended_pub_key(), Err(Error::InvalidParameter(_))));
        assert!(matches!(wallet.root_extended_pub_key_cow(), Err(Error::InvalidParameter(_))));
        assert!(wallet.root_extended_priv_key().is_err());
        let account = crate::AccountType::CoinJoin {
            index: ChildIndex::ZERO,
        };
        assert!(wallet.add_account(account, None).is_err());
        assert_eq!(wallet.compute_wallet_id(), ID);

        let random = || Wallet::new_seedless(Network::Testnet).unwrap().wallet_id;
        assert_ne!(random(), random());
    }

    #[test]
    fn upgrading_to_hd_keeps_the_id_and_the_imports() {
        for passphrase in [&b""[..], b"TREZOR"] {
            let passphrase = || Passphrase::from_slice(passphrase);
            let options = || WalletAccountCreationOptions::Default;
            let compat = MnemonicCompat::Bip39;
            let mut wallet = filled(seedless());
            let imported = format!("{:?}", wallet.imported());

            let refused = wallet.upgrade_to_hd("abandon", compat, passphrase(), options());
            assert!(matches!(refused, Err(UpgradeError::Mnemonic(_))));
            assert_eq!(wallet.to_bytes().unwrap(), filled(seedless()).to_bytes().unwrap());

            // The upgrade itself marks the ID as given.
            wallet.stored_id = false;
            wallet.upgrade_to_hd(PHRASE, compat, passphrase(), options()).unwrap();
            let fresh =
                Wallet::from_phrase(PHRASE, passphrase(), compat, Network::Testnet, options())
                    .unwrap();
            // The accounts are the seed's, and name this wallet.
            let shown = format!("{:?}", fresh.accounts);
            let (own, kept) = (format!("{:?}", fresh.wallet_id), format!("{ID:?}"));
            assert!(shown.contains(&own));
            assert_eq!(format!("{:?}", wallet.accounts), shown.replace(&own, &kept));
            assert_eq!(wallet.wallet_seed_bytes(), fresh.wallet_seed_bytes());
            assert_eq!(format!("{:?}", wallet.imported()), imported);
            assert_eq!((wallet.wallet_id, wallet.compute_wallet_id()), (ID, ID));

            // The ID survives the file, also once nothing imported is left.
            let scripts: Vec<_> =
                wallet.imported().entries().map(|e| e.script_pubkey.clone()).collect();
            for script in scripts {
                assert_eq!(wallet.remove_imported(&script), Ok(true));
            }
            let restored = Wallet::from_bytes(&wallet.to_bytes().unwrap()).unwrap();
            assert_eq!(restored.compute_wallet_id(), ID);

            // A second upgrade is refused before its phrase is looked at, as in Core.
            let refused = wallet.upgrade_to_hd("", compat, passphrase(), options());
            assert!(matches!(refused, Err(UpgradeError::AlreadyHd)));
        }
    }

    #[test]
    fn upgrades_that_cannot_work_are_refused() {
        let upgrade = |wallet: &mut Wallet| {
            wallet.upgrade_to_hd(
                "",
                MnemonicCompat::Bip39,
                Passphrase::new(Vec::new()),
                WalletAccountCreationOptions::Default,
            )
        };
        assert!(matches!(upgrade(&mut watch_only()), Err(UpgradeError::PrivateKeysDisabled)));
        let mut wallet = seedless();
        let account = crate::AccountType::CoinJoin {
            index: ChildIndex::ZERO,
        };
        let xpub = hd().accounts.coinjoin_accounts[&ChildIndex::ZERO].extended_public_key();
        wallet.add_account(account, Some(xpub)).unwrap();
        assert!(matches!(upgrade(&mut wallet), Err(UpgradeError::HasAccounts)));
    }

    /// serde writes what it wrote before imports existed, or nothing.
    #[cfg(feature = "serde")]
    #[test]
    fn serde_refuses_what_it_has_no_form_for() {
        let no_accounts = |mut wallet: Wallet| {
            wallet.accounts = AccountCollection::default();
            wallet
        };
        let json = serde_json::to_value(no_accounts(hd())).unwrap();
        assert!(json.get("imported").is_none() && json.get("stored_id").is_none());
        for wallet in [no_accounts(filled(hd())), seedless(), fill_watched(watch_only())] {
            assert!(serde_json::to_string(&wallet).is_err());
        }
        let mut injected = json;
        injected["imported"] = serde_json::json!([1]);
        injected["stored_id"] = serde_json::json!(true);
        let wallet: Wallet = serde_json::from_value(injected).unwrap();
        assert!(wallet.imported().is_empty());
        assert_eq!(wallet.compute_wallet_id(), hd().wallet_id);
    }
}
