//! Wallet helper methods
//!
//! This module contains helper methods and utility functions for wallets.

use super::initialization::WalletAccountCreationOptions;
use super::root_extended_keys::SEEDLESS;
use super::{Wallet, WalletType};
use crate::account::{Account, AccountType, StandardAccountType};
use crate::crypto::{CryptoError, SecretUse};
use crate::derivation_hardened;
use crate::derivation_p384::{self, ExtendedP384PrivKey};
use crate::error::Result;
use crate::secret::Passphrase;
use crate::{ChildIndex, Error, HardenedKeyPath, P384KeyPath};
use dashcore::ecdsa::{EcdsaPublicKey, EcdsaSecretKey};
use hex_conservative::DisplayHex;
use zeroize::Zeroizing;

impl WalletType {
    /// The seed, when these secrets may be used for `use_`; `None` without one.
    pub(super) fn seed(
        &self,
        use_: SecretUse,
    ) -> core::result::Result<Option<Zeroizing<[u8; 64]>>, CryptoError> {
        Ok(match self {
            WalletType::Mnemonic {
                mnemonic,
                ..
            } => Some(mnemonic.to_seed("")),
            WalletType::Seed {
                seed,
                ..
            } => Some(Zeroizing::new(*seed.as_bytes())),
            WalletType::MnemonicWithPassphrase {
                mnemonic,
                passphrase,
                ..
            } => {
                // Construction and decoding both refuse a BIP39 wallet whose passphrase is
                // not UTF-8, the only failure; a wallet edited in memory to hold one has
                // corrupt secrets.
                Some(mnemonic.to_seed(passphrase).map_err(|_| CryptoError::Corrupt)?)
            }
            WalletType::ExtendedPrivKey(_)
            | WalletType::ExternalSignable
            | WalletType::WatchOnly
            | WalletType::Seedless => None,
            WalletType::Encrypted(encrypted) => return encrypted.open(use_)?.seed(use_),
        })
    }
}

impl Wallet {
    /// Get a bip44 account and index
    pub fn get_bip44_account(&self, index: ChildIndex) -> Option<&Account> {
        self.accounts.standard_bip44_accounts.get(&index)
    }

    /// Get a bip32 account and index
    pub fn get_bip32_account(&self, index: ChildIndex) -> Option<&Account> {
        self.accounts.standard_bip32_accounts.get(&index)
    }

    /// Get a coinjoin account and index
    pub fn get_coinjoin_account(&self, index: ChildIndex) -> Option<&Account> {
        self.accounts.coinjoin_accounts.get(&index)
    }

    /// Get a mutable bip44 account by index
    pub fn get_bip44_account_mut(&mut self, index: ChildIndex) -> Option<&mut Account> {
        self.accounts.standard_bip44_accounts.get_mut(&index)
    }

    /// Get a mutable bip32 account and index
    pub fn get_bip32_account_mut(&mut self, index: ChildIndex) -> Option<&mut Account> {
        self.accounts.standard_bip32_accounts.get_mut(&index)
    }

    /// Get a mutable coinjoin account by index
    pub fn get_coinjoin_account_mut(&mut self, index: ChildIndex) -> Option<&mut Account> {
        self.accounts.coinjoin_accounts.get_mut(&index)
    }

    /// Get all accounts (both standard and coinjoin)
    pub fn all_accounts(&self) -> Vec<&Account> {
        self.accounts.all_accounts()
    }

    /// Get the count of accounts (both standard and coinjoin)
    pub fn account_count(&self) -> usize {
        self.accounts.count()
    }

    /// Get all account indices (both standard and coinjoin)
    pub fn account_indices(&self) -> Vec<ChildIndex> {
        let mut indices = self.accounts.all_indices();
        indices.sort();
        indices
    }

    /// Export wallet as watch-only.
    ///
    /// Preserves the wallet id so the downgraded copy stays addressable by the
    /// same identifier, and replaces every account with its watch-only
    /// counterpart, and every imported secret key with its public key. The
    /// resulting wallet carries no key material on the [`WalletType`] side —
    /// per-account xpubs inside `accounts` are the only state needed for tracking.
    pub fn to_watch_only(&self) -> Self {
        let mut watch_only = self.clone();
        watch_only.wallet_type = WalletType::WatchOnly;
        watch_only.imported.drop_secrets();

        // Convert all accounts to watch-only
        for account in watch_only.accounts.all_accounts_mut() {
            *account = account.to_watch_only();
        }

        watch_only
    }

    /// Check if wallet has a mnemonic
    pub fn has_mnemonic(&self) -> bool {
        match &self.wallet_type {
            WalletType::Mnemonic {
                ..
            }
            | WalletType::MnemonicWithPassphrase {
                ..
            } => true,
            WalletType::Seed {
                ..
            }
            | WalletType::ExtendedPrivKey(_)
            | WalletType::ExternalSignable
            | WalletType::WatchOnly
            | WalletType::Seedless => false,
            WalletType::Encrypted(encrypted) => encrypted.kind.has_mnemonic(),
        }
    }

    /// Check if wallet is watch-only
    pub fn is_watch_only(&self) -> bool {
        matches!(self.wallet_type, WalletType::WatchOnly)
    }

    /// Check if wallet supports external signing
    pub fn is_external_signable(&self) -> bool {
        matches!(self.wallet_type, WalletType::ExternalSignable)
    }

    /// Check if wallet can sign transactions (has private keys or can get them)
    pub fn can_sign(&self) -> bool {
        match &self.wallet_type {
            WalletType::WatchOnly => false,
            WalletType::Mnemonic {
                ..
            }
            | WalletType::Seed {
                ..
            }
            | WalletType::ExtendedPrivKey(_)
            | WalletType::ExternalSignable
            | WalletType::Seedless
            | WalletType::MnemonicWithPassphrase {
                ..
            }
            | WalletType::Encrypted(_) => true,
        }
    }

    /// Check if wallet has a seed (whether or not it is currently readable).
    pub fn has_seed(&self) -> bool {
        match &self.wallet_type {
            WalletType::Mnemonic {
                ..
            }
            | WalletType::Seed {
                ..
            }
            | WalletType::MnemonicWithPassphrase {
                ..
            } => true,
            WalletType::ExtendedPrivKey(_)
            | WalletType::ExternalSignable
            | WalletType::WatchOnly
            | WalletType::Seedless => false,
            WalletType::Encrypted(encrypted) => encrypted.kind.has_seed(),
        }
    }

    /// Get the wallet's 64-byte seed, if it has one, wiped when dropped.
    ///
    /// For mnemonic wallets this is the seed of the mnemonic with the wallet's
    /// passphrase (empty for [`WalletType::Mnemonic`]) under its compat mode.
    /// Wallets created from an extended private key, watch-only wallets and
    /// external-signable wallets have no seed and return `None`; so does a wallet
    /// whose secrets cannot be exported now ([`Wallet::try_wallet_seed_bytes`] tells
    /// the cases apart).
    pub fn wallet_seed_bytes(&self) -> Option<Zeroizing<[u8; 64]>> {
        self.try_wallet_seed_bytes().ok().flatten()
    }

    /// The wallet's 64-byte seed, wiped when dropped, or `None` for a wallet without
    /// one (created from an extended private key, watch-only, external-signable).
    /// For mnemonic wallets it is the seed of the mnemonic with the wallet's
    /// passphrase under its compat mode.
    ///
    /// # Errors
    /// The wallet's secrets may not be exported now ([`Wallet::require`] with
    /// [`SecretUse::Export`]). An unencrypted wallet never fails.
    pub fn try_wallet_seed_bytes(
        &self,
    ) -> core::result::Result<Option<Zeroizing<[u8; 64]>>, CryptoError> {
        self.seed_for(SecretUse::Export)
    }

    /// [`Wallet::try_wallet_seed_bytes`] gated on `use_` instead of [`SecretUse::Export`],
    /// for a caller that uses the seed without handing it out.
    pub fn seed_for(
        &self,
        use_: SecretUse,
    ) -> core::result::Result<Option<Zeroizing<[u8; 64]>>, CryptoError> {
        self.wallet_type.seed(use_)
    }

    /// The `key_wallet::Error` of a secret-access failure on an existing API (D17): a
    /// locked or mixing-only wallet is `InvalidState("wallet is locked")`.
    pub(crate) fn secret_access_error(error: CryptoError) -> Error {
        match error {
            CryptoError::Locked | CryptoError::MixingOnly => {
                Error::InvalidState(CryptoError::Locked.to_string())
            }
            other => Error::InvalidState(other.to_string()),
        }
    }

    /// The wallet's mnemonic passphrase, if it has a non-empty one (Core's
    /// `dumphdinfo` / `listdescriptors true`).
    ///
    /// # Errors
    /// `Error::InvalidState` when the wallet's secrets may not be exported now. An
    /// unencrypted wallet never fails.
    pub fn mnemonic_passphrase(&self) -> Result<Option<&Passphrase>> {
        let wallet_type = match &self.wallet_type {
            WalletType::Encrypted(encrypted) => {
                encrypted.open(SecretUse::Export).map_err(|e| Error::InvalidState(e.to_string()))?
            }
            clear => clear,
        };
        Ok(match wallet_type {
            WalletType::MnemonicWithPassphrase {
                passphrase,
                ..
            } if !passphrase.is_empty() => Some(passphrase),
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
            | WalletType::Encrypted(_)
            | WalletType::MnemonicWithPassphrase {
                ..
            } => None,
        })
    }

    /// Create accounts based on the provided creation options
    pub(crate) fn create_accounts_from_options(
        &mut self,
        options: WalletAccountCreationOptions,
    ) -> Result<()> {
        match options {
            WalletAccountCreationOptions::Default => {
                // Create default BIP32 account 0
                self.add_account(
                    AccountType::Standard {
                        index: ChildIndex::ZERO,
                        standard_account_type: StandardAccountType::BIP32Account,
                    },
                    None,
                )?;

                // Create default BIP44 account 0
                self.add_account(
                    AccountType::Standard {
                        index: ChildIndex::ZERO,
                        standard_account_type: StandardAccountType::BIP44Account,
                    },
                    None,
                )?;

                // Create default CoinJoin account 0
                self.add_account(
                    AccountType::CoinJoin {
                        index: ChildIndex::ZERO,
                    },
                    None,
                )?;

                // Create all special purpose accounts
                self.create_special_purpose_accounts()?;

                // Create default PlatformPayment account (account=0, key_class=0)
                self.add_account(
                    AccountType::PlatformPayment {
                        account: ChildIndex::ZERO,
                        key_class: ChildIndex::ZERO,
                    },
                    None,
                )?;
            }

            WalletAccountCreationOptions::AllAccounts(
                bip44_indices,
                bip32_indices,
                coinjoin_indices,
                top_up_accounts,
                platform_payment_specs,
            ) => {
                // Create specified BIP44 accounts
                for index in bip44_indices {
                    self.add_account(
                        AccountType::Standard {
                            index,
                            standard_account_type: StandardAccountType::BIP44Account,
                        },
                        None,
                    )?;
                }

                // Create specified BIP32 accounts
                for index in bip32_indices {
                    self.add_account(
                        AccountType::Standard {
                            index,
                            standard_account_type: StandardAccountType::BIP32Account,
                        },
                        None,
                    )?;
                }

                // Create specified CoinJoin accounts
                for index in coinjoin_indices {
                    self.add_account(
                        AccountType::CoinJoin {
                            index,
                        },
                        None,
                    )?;
                }

                // Create specified IdentityTopUp accounts
                for registration_index in top_up_accounts {
                    self.add_account(
                        AccountType::IdentityTopUp {
                            registration_index,
                        },
                        None,
                    )?;
                }

                // Create specified PlatformPayment accounts
                for spec in platform_payment_specs {
                    self.add_account(
                        AccountType::PlatformPayment {
                            account: spec.account,
                            key_class: spec.key_class,
                        },
                        None,
                    )?;
                }

                // Create all special purpose accounts
                self.create_special_purpose_accounts()?;
            }

            WalletAccountCreationOptions::BIP44AccountsOnly(bip44_indices) => {
                // Create BIP44 account 0 if not exists
                for index in bip44_indices {
                    self.add_account(
                        AccountType::Standard {
                            index,
                            standard_account_type: StandardAccountType::BIP44Account,
                        },
                        None,
                    )?;
                }
            }

            WalletAccountCreationOptions::SpecificAccounts(
                bip44_indices,
                bip32_indices,
                coinjoin_indices,
                topup_indices,
                platform_payment_specs,
                special_accounts,
            ) => {
                // Create specified BIP44 accounts
                for index in bip44_indices {
                    self.add_account(
                        AccountType::Standard {
                            index,
                            standard_account_type: StandardAccountType::BIP44Account,
                        },
                        None,
                    )?;
                }

                // Create specified BIP32 accounts
                for index in bip32_indices {
                    self.add_account(
                        AccountType::Standard {
                            index,
                            standard_account_type: StandardAccountType::BIP32Account,
                        },
                        None,
                    )?;
                }

                // Create specified CoinJoin accounts
                for index in coinjoin_indices {
                    self.add_account(
                        AccountType::CoinJoin {
                            index,
                        },
                        None,
                    )?;
                }

                // Create identity top-up accounts
                for registration_index in topup_indices {
                    self.add_account(
                        AccountType::IdentityTopUp {
                            registration_index,
                        },
                        None,
                    )?;
                }

                // Create specified PlatformPayment accounts
                for spec in platform_payment_specs {
                    self.add_account(
                        AccountType::PlatformPayment {
                            account: spec.account,
                            key_class: spec.key_class,
                        },
                        None,
                    )?;
                }

                // Create any additional special accounts if provided
                if let Some(special_types) = special_accounts {
                    for account_type in special_types {
                        self.add_account(account_type, None)?;
                    }
                }
            }

            WalletAccountCreationOptions::None => {
                // Don't create any accounts - useful for tests
            }
        }

        Ok(())
    }

    /// Create all special purpose accounts
    fn create_special_purpose_accounts(&mut self) -> Result<()> {
        // Identity registration account
        self.add_account(AccountType::IdentityRegistration, None)?;

        // Identity invitation account
        self.add_account(AccountType::IdentityInvitation, None)?;

        // Identity top-up not bound to identity
        self.add_account(AccountType::IdentityTopUpNotBoundToIdentity, None)?;

        // Asset lock address top-up
        self.add_account(AccountType::AssetLockAddressTopUp, None)?;

        // Asset lock shielded address top-up
        self.add_account(AccountType::AssetLockShieldedAddressTopUp, None)?;

        // Provider keys accounts
        self.add_account(AccountType::ProviderVotingKeys, None)?;
        self.add_account(AccountType::ProviderOwnerKeys, None)?;
        // Operator (BLS) and platform-node (Ed25519) keys are derived from the
        // raw wallet seed in their own scheme (matching DashSync/dashbls), not
        // from the secp256k1 root key — so they can only be auto-created for
        // wallets that carry a seed. Seedless wallets (extended-priv-key based)
        // can still add them explicitly via add_bls_account/add_eddsa_account
        // with an externally supplied seed.
        if self.has_seed() {
            #[cfg(feature = "bls")]
            self.add_bls_account(AccountType::ProviderOperatorKeys, None)?;
            #[cfg(feature = "eddsa")]
            self.add_eddsa_account(AccountType::ProviderPlatformKeys, None)?;
        }

        Ok(())
    }

    /// Derive an extended private key at a specific derivation path
    ///
    /// This will return the extended private key for the given derivation path.
    /// Only works for wallets that have access to the private keys (not watch-only).
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The extended private key, or an error if the wallet is watch-only or path is invalid
    pub fn derive_extended_private_key(
        &self,
        path: &crate::DerivationPath,
    ) -> Result<crate::bip32::ExtendedPrivKey> {
        let master = match &self.wallet_type {
            WalletType::Mnemonic {
                root_extended_private_key,
                ..
            } => root_extended_private_key.to_extended_priv_key(self.network),
            WalletType::Seed {
                root_extended_private_key,
                ..
            } => root_extended_private_key.to_extended_priv_key(self.network),
            WalletType::ExtendedPrivKey(root_priv) => root_priv.to_extended_priv_key(self.network),
            WalletType::MnemonicWithPassphrase {
                root_extended_private_key,
                ..
            } => root_extended_private_key.to_extended_priv_key(self.network),
            WalletType::ExternalSignable => {
                return Err(Error::InvalidParameter(
                    "External signable wallet has no private key".to_string(),
                ));
            }
            WalletType::WatchOnly => {
                return Err(Error::InvalidParameter(
                    "Cannot derive private keys from watch-only wallet".to_string(),
                ));
            }
            WalletType::Seedless => return Err(Error::InvalidParameter(SEEDLESS.into())),
            WalletType::Encrypted(_) => {
                self.root_extended_priv_key()?.to_extended_priv_key(self.network)
            }
        };

        master.derive_priv(path).map_err(|e| e.into())
    }

    /// Derive a private key at a specific derivation path
    ///
    /// This will return the private key (SecretKey) for the given derivation path.
    /// Only works for wallets that have access to the private keys (not watch-only).
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The private key, or an error if the wallet is watch-only or the path
    /// is invalid.
    pub fn derive_private_key(&self, path: &crate::DerivationPath) -> Result<EcdsaSecretKey> {
        let extended = self.derive_extended_private_key(path)?;
        Ok(extended.private_key.clone())
    }

    /// Returns the private key at `key_path` in the Dash hardened tree, in the form Dash Platform
    /// takes it. The tree starts from the BIP39 seed, which a wallet made from an extended private
    /// key does not have.
    pub fn derive_hardened_private_key(
        &self,
        key_path: &HardenedKeyPath,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let seed = self.bip39_seed()?;
        derivation_hardened::derive_private_key(&seed, key_path)
    }

    /// Returns the extended private key at `key_path` in the Dash P-384 tree. The tree starts from
    /// the BIP39 seed, which a wallet made from an extended private key does not have.
    pub fn derive_p384_extended_private_key(
        &self,
        key_path: &P384KeyPath,
    ) -> Result<ExtendedP384PrivKey> {
        let seed = self.bip39_seed()?;
        derivation_p384::derive_extended_private_key(&seed, key_path)
    }

    fn bip39_seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        self.wallet_seed_bytes().ok_or_else(|| {
            Error::InvalidParameter(
                "This key derives from the BIP39 seed, which this wallet does not have".to_string(),
            )
        })
    }

    /// Derive a private key at a specific derivation path and return as WIF
    ///
    /// This will return the private key in WIF format for the given derivation path.
    /// Only works for wallets that have access to the private keys (not watch-only).
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The private key in WIF format, or an error if the wallet is watch-only or path is invalid
    pub fn derive_private_key_as_wif(&self, path: &crate::DerivationPath) -> Result<String> {
        let private_key = self.derive_private_key(path)?;

        // Convert to WIF format
        let dash_key = dashcore::PrivateKey::new(private_key, self.network);
        Ok(dash_key.to_wif())
    }

    /// Derive an extended public key at a specific derivation path from the wallet's root.
    ///
    /// # Behavior by wallet type
    /// * `Mnemonic`, `Seed`, `ExtendedPrivKey`: works for both hardened and non-hardened paths.
    /// * `WatchOnly` / `ExternalSignable`: **cannot derive from the root at all** — these
    ///   unit variants carry no root key material. Hardened paths fail because there's no
    ///   private key on hand, and non-hardened paths fail because there's no root xpub
    ///   either. For these wallets, fetch the relevant account via
    ///   [`Wallet::get_bip44_account`] (or similar) and derive non-hardened paths from
    ///   [`Account::extended_public_key`](crate::account::Account::extended_public_key)
    ///   directly.
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The extended public key, or an error if the path cannot be derived for this
    /// wallet type (see above).
    pub fn derive_extended_public_key(
        &self,
        path: &crate::DerivationPath,
    ) -> Result<crate::bip32::ExtendedPubKey> {
        // Check if the path contains hardened derivation
        let has_hardened = path.into_iter().any(|child| child.is_hardened());

        if has_hardened && !self.can_sign() {
            return Err(Error::InvalidParameter(
                "Cannot derive hardened extended public keys from watch-only wallet".to_string(),
            ));
        }

        if has_hardened {
            // For hardened paths, derive the extended private key first, then get extended public key
            let extended_private = self.derive_extended_private_key(path)?;
            use crate::bip32::ExtendedPubKey;
            Ok(ExtendedPubKey::from_priv(&extended_private))
        } else {
            // For non-hardened paths, derive from the root public key. Watch-only and
            // external-signable unit variants have no root key on hand — surface a
            // path-specific message pointing callers at per-account xpubs instead of
            // just propagating the generic "root pub key unavailable" error.
            let root_xpub = self.root_extended_pub_key().map_err(|_| {
                Error::InvalidParameter(
                    "Cannot derive from the root xpub for watch-only or external-signable \
                     wallets; fetch the relevant account (e.g. wallet.get_bip44_account(idx)) \
                     and derive non-hardened paths from its extended_public_key() instead"
                        .to_string(),
                )
            })?;
            let xpub = root_xpub.to_extended_pub_key(self.network);
            xpub.derive_pub(path).map_err(|e| e.into())
        }
    }

    /// Derive a public key at a specific derivation path from the wallet's root.
    ///
    /// See [`Wallet::derive_extended_public_key`] for the per-wallet-type behavior
    /// (in particular, watch-only and external-signable wallets cannot derive from
    /// the root — use per-account xpubs instead).
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The public key, or an error if the path cannot be derived for this
    /// wallet type.
    pub fn derive_public_key(&self, path: &crate::DerivationPath) -> Result<EcdsaPublicKey> {
        // Check if the path contains hardened derivation
        let has_hardened = path.into_iter().any(|child| child.is_hardened());

        if has_hardened && !self.can_sign() {
            return Err(Error::InvalidParameter(
                "Cannot derive hardened public keys from watch-only wallet".to_string(),
            ));
        }

        if has_hardened {
            // For hardened paths, derive the private key first, then get public key
            let private_key = self.derive_private_key(path)?;

            Ok(private_key.public_key())
        } else {
            // For non-hardened paths, derive directly from public key
            let extended = self.derive_extended_public_key(path)?;
            Ok(extended.public_key)
        }
    }

    /// Derive a public key at a specific derivation path from the wallet's root
    /// and return it as a hex string.
    ///
    /// See [`Wallet::derive_extended_public_key`] for the per-wallet-type behavior
    /// (in particular, watch-only and external-signable wallets cannot derive from
    /// the root — use per-account xpubs instead).
    ///
    /// # Arguments
    /// * `path` - The derivation path (e.g., "m/44'/5'/0'/0/0")
    ///
    /// # Returns
    /// The public key as a hex string, or an error if the path cannot be derived
    /// for this wallet type.
    pub fn derive_public_key_as_hex(&self, path: &crate::DerivationPath) -> Result<String> {
        let public_key = self.derive_public_key(path)?;

        // Return as hex string
        let serialized = public_key.to_compressed();
        Ok(serialized.to_lower_hex_string())
    }

    /// Get the extended public key for a specific account type
    ///
    /// This helper method retrieves the extended public key for a given account type
    /// from the wallet's account collection.
    ///
    /// # Arguments
    /// * `account_type` - The type of account to get the xpub for
    /// * `account_index` - The account index for indexed account types
    ///
    /// # Returns
    /// The extended public key for the account, or None if not found
    pub fn extended_public_key_for_account_type(
        &self,
        account_type: &crate::transaction_checking::transaction_router::AccountTypeToCheck,
        account_index: Option<ChildIndex>,
    ) -> Option<crate::bip32::ExtendedPubKey> {
        let coll = &self.accounts;
        match account_type {
            crate::transaction_checking::transaction_router::AccountTypeToCheck::StandardBIP44 => {
                account_index.and_then(|idx| coll.standard_bip44_accounts.get(&idx).map(|a| a.account_xpub))
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::StandardBIP32 => {
                account_index.and_then(|idx| coll.standard_bip32_accounts.get(&idx).map(|a| a.account_xpub))
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::CoinJoin => {
                account_index.and_then(|idx| coll.coinjoin_accounts.get(&idx).map(|a| a.account_xpub))
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::IdentityRegistration => {
                coll.identity_registration.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::IdentityTopUp => {
                account_index.and_then(|idx| coll.identity_topup.get(&idx).map(|a| a.account_xpub))
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::IdentityTopUpNotBound => {
                coll.identity_topup_not_bound.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::IdentityInvitation => {
                coll.identity_invitation.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::AssetLockAddressTopUp => {
                coll.asset_lock_address_topup.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::AssetLockShieldedAddressTopUp => {
                coll.asset_lock_shielded_address_topup.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::ProviderVotingKeys => {
                coll.provider_voting_keys.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::ProviderOwnerKeys => {
                coll.provider_owner_keys.as_ref().map(|a| a.account_xpub)
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::ProviderOperatorKeys |
            crate::transaction_checking::transaction_router::AccountTypeToCheck::ProviderPlatformKeys => {
                // These use BLS/EdDSA keys, not regular xpubs
                None
            }
            crate::transaction_checking::transaction_router::AccountTypeToCheck::DashpayReceivingFunds |
            crate::transaction_checking::transaction_router::AccountTypeToCheck::DashpayExternalAccount => {
                // Currently not retrieved via this helper
                None
            }
        }
    }

    /// Get a [`crate::KeySource`] capable of public (watch-side) derivation
    /// for a specific account.
    ///
    /// Takes the fully-keyed [`crate::account::AccountType`] rather than an
    /// [`crate::transaction_checking::transaction_router::AccountTypeToCheck`],
    /// so accounts identified by more than an index — the Dashpay contact
    /// chains, keyed by the friendship's two identity ids — resolve as well.
    /// ECDSA accounts yield [`crate::KeySource::Public`], while the BLS
    /// provider operator account yields `KeySource::BLSPublic`
    /// (legacy-scheme non-hardened derivation) so gap-limit maintenance can
    /// extend the operator key pool just like the owner/voting pools.
    ///
    /// Returns [`crate::KeySource::NoKeySource`] for the Ed25519 platform node
    /// account, which cannot derive publicly (SLIP-0010 supports hardened
    /// derivation only), and for accounts the wallet does not hold.
    pub fn key_source_for_account(
        &self,
        account_type: crate::account::AccountType,
    ) -> crate::KeySource {
        match account_type {
            #[cfg(feature = "bls")]
            crate::account::AccountType::ProviderOperatorKeys => self
                .accounts
                .provider_operator_keys
                .as_ref()
                .map(|a| crate::KeySource::BLSPublic(a.bls_public_key.clone()))
                .unwrap_or(crate::KeySource::NoKeySource),
            _ => self
                .accounts
                .account_of_type(account_type)
                .map(|a| crate::KeySource::Public(a.account_xpub))
                .unwrap_or(crate::KeySource::NoKeySource),
        }
    }
}

#[cfg(all(test, any(feature = "bls", feature = "eddsa")))]
mod tests {
    use super::*;

    /// Locked and mixing-only both read as Core's "wallet is locked" on the existing APIs.
    #[test]
    fn secret_access_errors() {
        for error in [CryptoError::Locked, CryptoError::MixingOnly] {
            assert_eq!(
                Wallet::secret_access_error(error),
                Error::InvalidState("wallet is locked".into())
            );
        }
        assert_eq!(
            Wallet::secret_access_error(CryptoError::Corrupt),
            Error::InvalidState(CryptoError::Corrupt.to_string())
        );
    }
}
