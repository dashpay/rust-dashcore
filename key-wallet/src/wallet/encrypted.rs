//! The wallet type of an encrypted wallet.
//!
//! Always compiled, so that a build without the `encryption` feature still reads and writes an
//! encrypted wallet. In such a build it is always locked.

use core::fmt;

use zeroize::Zeroize;

use super::root_extended_keys::RootExtendedPubKey;
use super::WalletType;
use crate::crypto::{CryptoError, LockState, MasterKeyRecord, SealedRecord, SecretUse};
#[cfg(feature = "encryption")]
use crate::crypto::{MasterKey, UnlockMode};

/// Which wallet type an encrypted wallet hides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// [`WalletType::Mnemonic`]
    Mnemonic,
    /// [`WalletType::Seed`]
    Seed,
    /// [`WalletType::ExtendedPrivKey`]
    ExtendedPrivKey,
    /// [`WalletType::MnemonicWithPassphrase`]
    MnemonicWithPassphrase,
    /// [`WalletType::Seedless`]
    Seedless,
}

impl SecretKind {
    /// `None` for a wallet type that cannot hold secret keys, or is encrypted already.
    #[cfg(feature = "encryption")]
    pub(super) fn of(wallet_type: &WalletType) -> Option<Self> {
        Some(match wallet_type {
            WalletType::Mnemonic {
                ..
            } => Self::Mnemonic,
            WalletType::Seed {
                ..
            } => Self::Seed,
            WalletType::ExtendedPrivKey(_) => Self::ExtendedPrivKey,
            WalletType::MnemonicWithPassphrase {
                ..
            } => Self::MnemonicWithPassphrase,
            WalletType::Seedless => Self::Seedless,
            WalletType::ExternalSignable | WalletType::WatchOnly | WalletType::Encrypted(_) => {
                return None
            }
        })
    }

    pub(super) fn has_mnemonic(self) -> bool {
        matches!(self, Self::Mnemonic | Self::MnemonicWithPassphrase)
    }

    pub(super) fn has_seed(self) -> bool {
        self.has_mnemonic() || self == Self::Seed
    }
}

/// An encrypted wallet's secrets, and what is known about them while it is locked.
///
/// The imported secret keys are sealed one by one in the wallet's imported entries. A clone is
/// always locked.
pub struct EncryptedWallet {
    pub(super) master: MasterKeyRecord,
    /// The wallet type, sealed.
    pub(super) secret: SealedRecord,
    pub(super) kind: SecretKind,
    /// `None` for a seedless wallet. Checked against the secret on unlock.
    pub(super) root_xpub: Option<RootExtendedPubKey>,
    #[cfg(feature = "encryption")]
    pub(super) unlocked: Option<Unlocked>,
}

/// What an unlocked wallet holds in clear. Both parts wipe themselves.
#[cfg(feature = "encryption")]
pub(super) struct Unlocked {
    pub(super) key: MasterKey,
    pub(super) wallet_type: Box<WalletType>,
    pub(super) mode: UnlockMode,
}

impl EncryptedWallet {
    #[cfg(feature = "bincode")]
    pub(super) fn locked(
        master: MasterKeyRecord,
        secret: SealedRecord,
        kind: SecretKind,
        root_xpub: Option<RootExtendedPubKey>,
    ) -> Self {
        Self {
            master,
            secret,
            kind,
            root_xpub,
            #[cfg(feature = "encryption")]
            unlocked: None,
        }
    }

    /// Which wallet type is encrypted.
    pub fn kind(&self) -> SecretKind {
        self.kind
    }

    /// The encrypted master key, which names the cost of an unlock.
    pub fn master_key_record(&self) -> &MasterKeyRecord {
        &self.master
    }

    pub(super) fn lock_state(&self) -> LockState {
        #[cfg(feature = "encryption")]
        if let Some(unlocked) = &self.unlocked {
            return match unlocked.mode {
                UnlockMode::Full => LockState::Unlocked,
                UnlockMode::MixingOnly => LockState::UnlockedMixingOnly,
            };
        }
        LockState::Locked
    }

    /// The wallet type in clear, never [`WalletType::Encrypted`].
    pub(super) fn open(&self, use_: SecretUse) -> Result<&WalletType, CryptoError> {
        self.lock_state().require(use_)?;
        #[cfg(feature = "encryption")]
        if let Some(unlocked) = &self.unlocked {
            return Ok(&unlocked.wallet_type);
        }
        Err(CryptoError::Locked)
    }
}

/// The copy is locked: an unlocked one would outlive the lock of the original.
impl Clone for EncryptedWallet {
    fn clone(&self) -> Self {
        Self {
            master: self.master.clone(),
            secret: self.secret.clone(),
            kind: self.kind,
            root_xpub: self.root_xpub.clone(),
            #[cfg(feature = "encryption")]
            unlocked: None,
        }
    }
}

/// Locks the wallet. What is left is encrypted or public.
impl Zeroize for EncryptedWallet {
    fn zeroize(&mut self) {
        #[cfg(feature = "encryption")]
        {
            self.unlocked = None;
        }
    }
}

impl fmt::Debug for EncryptedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedWallet")
            .field("kind", &self.kind)
            .field("state", &self.lock_state())
            .field("master", &self.master)
            .finish_non_exhaustive()
    }
}
