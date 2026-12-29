//! Account management methods for wallets
//!
//! This module contains methods for creating and managing accounts within wallets.

#[cfg(feature = "bincode")]
use super::account_check::given_accounts;
use super::encrypted::SecretKind;
use super::{Wallet, WalletType};
#[cfg(feature = "bls")]
use crate::account::BLSAccount;
#[cfg(feature = "eddsa")]
use crate::account::EdDSAAccount;
use crate::account::{Account, AccountCollection, AccountType};
use crate::bip32::ExtendedPubKey;
use crate::crypto::SecretUse;
#[cfg(all(feature = "bincode", not(feature = "encryption")))]
use crate::crypto::{CryptoError, SealedRecord};
use crate::error::{Error, Result};
#[cfg(any(feature = "bls", feature = "eddsa"))]
use subtle::ConstantTimeEq;

const NOT_DERIVED: &str = "account key does not match the wallet's derivation";

impl Wallet {
    /// Add a new account to the wallet
    ///
    /// # Arguments
    /// * `account_type` - The type of account to create
    /// * `account_xpub` - Optional extended public key for the account. If not provided,
    ///   the account is derived from the wallet's in-wallet private key.
    ///
    /// # Returns
    /// Ok(()) if the account was successfully added
    ///
    /// # Errors
    /// Returns [`Error::KeylessWalletRequiresAccountKey`] when `account_xpub` is
    /// `None` on a keyless wallet (watch-only / external-signable): such wallets
    /// hold no in-wallet private key, so pass the account's xpub via `Some(..)`.
    /// An encrypted wallet has to be fully unlocked ([`Error::InvalidState`]) for every
    /// account but a contact's, and refuses an `account_xpub` it does not derive, unless it
    /// is seedless.
    pub fn add_account(
        &mut self,
        account_type: AccountType,
        account_xpub: Option<ExtendedPubKey>,
    ) -> Result<()> {
        // Get a unique wallet ID for this wallet first
        let wallet_id = self.get_wallet_id();

        // Create the account based on whether we have an xpub or need to derive
        let account = if let Some(xpub) = account_xpub {
            self.check_given_account(account_type, &xpub)?;
            // Use the provided extended public key
            Account::new(Some(wallet_id), account_type, xpub, self.network)?
        } else {
            self.derive_account(account_type)?
        };

        // Check if account already exists
        if self.accounts.contains_account_type(&account_type) {
            return Err(Error::InvalidParameter(format!(
                "Account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        let xpub = &account.account_xpub;
        if !account_type.is_contact_owned()
            && self.accounts.all_accounts().iter().any(|a| {
                !a.account_type.is_contact_owned()
                    && a.account_xpub.public_key == xpub.public_key
                    && a.account_xpub.chain_code == xpub.chain_code
            })
        {
            return Err(Error::InvalidParameter(format!(
                "Extended public key of {:?} is already used by another account",
                account_type
            )));
        }

        // Insert into the collection
        self.change_accounts(|accounts| accounts.insert(account))
    }

    /// Derives an account from the wallet's secret key.
    fn derive_account(&self, account_type: AccountType) -> Result<Account> {
        let derivation_path = account_type.derivation_path(self.network);
        let root_key = self.root_extended_priv_key().map_err(|e| match e {
            Error::InvalidState(_) => e,
            _ => Error::KeylessWalletRequiresAccountKey {
                account_type,
                required_key: "extended public key (xpub)",
            },
        })?;
        let master_key = root_key.to_extended_priv_key(self.network);
        let account_xpriv = master_key.derive_priv(&derivation_path).map_err(Error::Bip32)?;
        Account::from_xpriv(Some(self.wallet_id), account_type, account_xpriv, self.network)
    }

    /// Removes the account of a type, and returns whether there was one. Its managed state and
    /// addresses are the caller's to drop.
    ///
    /// # Errors
    /// An encrypted wallet has to be fully unlocked ([`Error::InvalidState`]) for an account that
    /// was given to it and that it cannot derive. Nothing changes then.
    pub fn remove_account(&mut self, account_type: &AccountType) -> Result<bool> {
        self.change_accounts(|accounts| Ok(accounts.remove(account_type)))
    }

    /// Changes the accounts. The secret of an encrypted wallet names those it cannot derive, so
    /// it is sealed again when they change. Nothing changes on an error.
    fn change_accounts<T>(
        &mut self,
        change: impl FnOnce(&mut AccountCollection) -> core::result::Result<T, &'static str>,
    ) -> Result<T> {
        let refused = |e: &str| Error::InvalidParameter(e.to_string());
        #[cfg(feature = "bincode")]
        if let WalletType::Encrypted(encrypted) = &self.wallet_type {
            let kind = encrypted.kind;
            let mut accounts = self.accounts.clone();
            let result = change(&mut accounts).map_err(refused)?;
            let given =
                |accounts| given_accounts(accounts, kind != SecretKind::Seedless, kind.has_seed());
            if given(&accounts) != given(&self.accounts) {
                let secret = self.reseal_accounts(&accounts).map_err(Self::secret_access_error)?;
                self.store_wallet_secret(Some(secret));
            }
            self.accounts = accounts;
            return Ok(result);
        }
        change(&mut self.accounts).map_err(refused)
    }

    /// Without the `encryption` feature an encrypted wallet is always locked.
    #[cfg(all(feature = "bincode", not(feature = "encryption")))]
    fn reseal_accounts(
        &self,
        _: &AccountCollection,
    ) -> core::result::Result<SealedRecord, CryptoError> {
        Err(CryptoError::Locked)
    }

    /// An encrypted wallet checks its accounts against its root key on unlock, so one with a
    /// root key takes only an account it derives itself, or a contact's.
    fn check_given_account(&self, account_type: AccountType, xpub: &ExtendedPubKey) -> Result<()> {
        let WalletType::Encrypted(encrypted) = &self.wallet_type else {
            return Ok(());
        };
        if account_type.is_contact_owned() {
            return Ok(());
        }
        if encrypted.kind == SecretKind::Seedless {
            return self.require(SecretUse::General).map_err(Self::secret_access_error);
        }
        let own = self.derive_account(account_type)?.account_xpub;
        if (own.public_key, own.chain_code) != (xpub.public_key, xpub.chain_code) {
            return Err(Error::InvalidParameter(NOT_DERIVED.into()));
        }
        Ok(())
    }

    /// The same for an account made from a given seed.
    #[cfg(any(feature = "bls", feature = "eddsa"))]
    fn check_given_seed(&self, seed: &[u8]) -> Result<()> {
        if !matches!(self.wallet_type, WalletType::Encrypted(_)) {
            return Ok(());
        }
        let own = self.seed_for(SecretUse::General).map_err(Self::secret_access_error)?;
        if own.is_some_and(|own| !bool::from(own[..].ct_eq(seed))) {
            return Err(Error::InvalidParameter(NOT_DERIVED.into()));
        }
        Ok(())
    }

    /// Add a new BLS account to the wallet
    ///
    /// BLS accounts are used for Platform/masternode operations.
    ///
    /// The seed (whether provided or taken from the wallet) is fed directly
    /// into the BLS HD master key and the account's derivation path is applied
    /// in the BLS scheme, matching DashSync/dashbls.
    ///
    /// # Arguments
    /// * `account_type` - The type of account (must be ProviderOperatorKeys)
    /// * `bls_seed` - Optional wallet seed (typically the 64-byte BIP39 seed)
    ///   for BLS key generation. If not provided, the wallet's own seed is used.
    ///
    /// # Returns
    /// Ok(()) if the account was successfully added
    ///
    /// # Errors
    /// Returns [`Error::KeylessWalletRequiresAccountKey`] when `bls_seed` is `None`
    /// on a wallet without a stored seed (watch-only / external-signable /
    /// created from an extended private key): pass the seed via `Some(..)`.
    #[cfg(feature = "bls")]
    pub fn add_bls_account(
        &mut self,
        account_type: AccountType,
        bls_seed: Option<&[u8]>,
    ) -> Result<()> {
        // Validate account type
        if !matches!(account_type, AccountType::ProviderOperatorKeys) {
            return Err(Error::InvalidParameter(
                "BLS accounts can only be ProviderOperatorKeys".to_string(),
            ));
        }

        // Get a unique wallet ID for this wallet first
        let wallet_id = self.get_wallet_id();

        // Use the provided seed, or fall back to the wallet's own seed.
        // BLS provider keys must be derived from the raw seed in the BLS
        // scheme (dashbls ExtendedPrivateKey::FromSeed) — they cannot be
        // derived from a secp256k1 extended private key.
        let bls_account = if let Some(seed) = bls_seed {
            self.check_given_seed(seed)?;
            BLSAccount::from_seed(Some(wallet_id.to_vec()), account_type, seed, self.network)?
        } else {
            let seed = self
                .seed_for(SecretUse::General)
                .map_err(Self::secret_access_error)?
                .ok_or(Error::KeylessWalletRequiresAccountKey {
                    account_type,
                    required_key: "wallet seed (e.g. 64-byte BIP39 seed)",
                })?;
            BLSAccount::from_seed(Some(wallet_id.to_vec()), account_type, &seed[..], self.network)?
        };

        // Check if account already exists
        if self.accounts.contains_account_type(&account_type) {
            return Err(Error::InvalidParameter(format!(
                "Account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.change_accounts(|accounts| accounts.insert_bls_account(bls_account))
    }

    /// Add a new EdDSA account to the wallet
    ///
    /// EdDSA accounts are used for Platform operations.
    ///
    /// The seed (whether provided or taken from the wallet) is fed directly
    /// into the SLIP-0010 Ed25519 master key and the account's derivation path
    /// is applied in the Ed25519 scheme, matching DashSync.
    ///
    /// # Arguments
    /// * `account_type` - The type of account (must be ProviderPlatformKeys)
    /// * `ed25519_seed` - Optional wallet seed (typically the 64-byte BIP39
    ///   seed) for Ed25519 key generation. If not provided, the wallet's own
    ///   seed is used.
    ///
    /// # Returns
    /// Ok(()) if the account was successfully added
    ///
    /// # Errors
    /// Returns [`Error::KeylessWalletRequiresAccountKey`] when `ed25519_seed` is `None`
    /// on a wallet without a stored seed (watch-only / external-signable /
    /// created from an extended private key): pass the seed via `Some(..)`.
    #[cfg(feature = "eddsa")]
    pub fn add_eddsa_account(
        &mut self,
        account_type: AccountType,
        ed25519_seed: Option<&[u8]>,
    ) -> Result<()> {
        // Validate account type
        if !matches!(account_type, AccountType::ProviderPlatformKeys) {
            return Err(Error::InvalidParameter(
                "EdDSA accounts can only be ProviderPlatformKeys".to_string(),
            ));
        }

        // Get a unique wallet ID for this wallet first
        let wallet_id = self.get_wallet_id();

        // Use the provided seed, or fall back to the wallet's own seed.
        // Platform node keys must be derived from the raw seed via SLIP-0010 —
        // they cannot be derived from a secp256k1 extended private key.
        let eddsa_account = if let Some(seed) = ed25519_seed {
            self.check_given_seed(seed)?;
            EdDSAAccount::from_seed(Some(wallet_id.to_vec()), account_type, seed, self.network)?
        } else {
            let seed = self
                .seed_for(SecretUse::General)
                .map_err(Self::secret_access_error)?
                .ok_or(Error::KeylessWalletRequiresAccountKey {
                    account_type,
                    required_key: "wallet seed (e.g. 64-byte BIP39 seed)",
                })?;
            EdDSAAccount::from_seed(
                Some(wallet_id.to_vec()),
                account_type,
                &seed[..],
                self.network,
            )?
        };

        // Check if account already exists
        if self.accounts.contains_account_type(&account_type) {
            return Err(Error::InvalidParameter(format!(
                "Account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.change_accounts(|accounts| accounts.insert_eddsa_account(eddsa_account))
    }

    /// Get the wallet ID for this wallet
    fn get_wallet_id(&self) -> [u8; 32] {
        self.wallet_id
    }
}
