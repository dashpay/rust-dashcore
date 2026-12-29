//! Lock state and the gate every secret-reading path goes through.
//!
//! Always compiled: without the `encryption` feature an encrypted wallet is always locked.

use super::{Wallet, WalletType};
use crate::bip32::ExtendedPrivKey;
use crate::crypto::{CryptoError, LockState, SecretUse};

impl Wallet {
    /// Whether the wallet's secrets are encrypted, and how far they are unlocked.
    pub fn lock_state(&self) -> LockState {
        match &self.wallet_type {
            WalletType::Mnemonic {
                ..
            }
            | WalletType::Seed {
                ..
            }
            | WalletType::ExtendedPrivKey(_)
            | WalletType::ExternalSignable
            | WalletType::WatchOnly
            | WalletType::Seedless
            | WalletType::MnemonicWithPassphrase {
                ..
            } => LockState::Unencrypted,
            WalletType::Encrypted(encrypted) => encrypted.lock_state(),
        }
    }

    /// Checks that the wallet's secrets may be used for `use_`: always for an
    /// unencrypted or fully unlocked wallet; for CoinJoin and key-pool top-up only
    /// while unlocked for mixing; never while locked. Says nothing about whether
    /// the wallet holds secrets at all.
    pub fn require(&self, use_: SecretUse) -> Result<(), CryptoError> {
        self.lock_state().require(use_)
    }

    /// The wallet type with its secrets in clear, never [`WalletType::Encrypted`].
    ///
    /// # Errors
    /// Those of [`require`](Self::require), for an encrypted wallet. An unencrypted one never
    /// fails.
    pub fn wallet_type_for(&self, use_: SecretUse) -> Result<&WalletType, CryptoError> {
        match &self.wallet_type {
            WalletType::Encrypted(encrypted) => encrypted.open(use_),
            clear => Ok(clear),
        }
    }

    /// The wallet's root key, for a use that a wallet unlocked for mixing only may allow.
    /// [`derive_extended_private_key`](Self::derive_extended_private_key) needs a full unlock.
    ///
    /// # Errors
    /// Those of [`require`](Self::require), and an error for a wallet without a root key.
    pub fn root_key_for(&self, use_: SecretUse) -> crate::Result<ExtendedPrivKey> {
        let wallet_type = self.wallet_type_for(use_).map_err(Self::secret_access_error)?;
        Ok(wallet_type.root_key()?.to_extended_priv_key(self.network))
    }
}
