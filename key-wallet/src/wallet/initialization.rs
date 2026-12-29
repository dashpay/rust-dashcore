//! Wallet initialization methods
//!
//! This module contains all methods for creating and initializing wallets.

use super::encrypted::SecretKind;
use super::imported::ImportedKeys;
use super::root_extended_keys::{RootExtendedPrivKey, RootExtendedPubKey};
use super::{Wallet, WalletType};
use crate::account::account_collection::AccountCollection;
use crate::account::AccountType;
use crate::bip32::{ChildIndex, ExtendedPrivKey, ExtendedPubKey};
use crate::crypto::CryptoError;
use crate::error::{Error, Result};
use crate::mnemonic::{Language, Mnemonic, MnemonicCompat, MnemonicError, WalletMnemonic};
use crate::secret::Passphrase;
use crate::seed::Seed;
use crate::Network;
use std::collections::BTreeSet;

/// Set of BIP44 account indices to create
pub type WalletAccountCreationBIP44Accounts = BTreeSet<ChildIndex>;

/// Set of BIP32 account indices to create
pub type WalletAccountCreationBIP32Accounts = BTreeSet<ChildIndex>;

/// Set of CoinJoin account indices to create
pub type WalletAccountCreationCoinjoinAccounts = BTreeSet<ChildIndex>;

/// Set of identity top-up account registration indices to create
pub type WalletAccountCreationTopUpAccounts = BTreeSet<ChildIndex>;

/// Specification for a PlatformPayment account to create
///
/// PlatformPayment accounts (DIP-17) use the derivation path:
/// `m/9'/coin_type'/17'/account'/key_class'/index`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlatformPaymentAccountSpec {
    /// Account index (hardened) - the account' level in the derivation path
    pub account: ChildIndex,
    /// Key class (hardened) - defaults to 0', 1' is reserved for change-like segregation
    pub key_class: ChildIndex,
}

/// Set of PlatformPayment account specs to create
pub type WalletAccountCreationPlatformPaymentAccounts = BTreeSet<PlatformPaymentAccountSpec>;

/// Options for specifying which accounts to create when initializing a wallet
#[derive(Debug, Clone, Default)]
pub enum WalletAccountCreationOptions {
    /// Default account creation: Creates account 0 for BIP32, BIP44, account 0 for CoinJoin,
    /// and all special purpose accounts (Identity Registration, Identity Invitation,
    /// Provider keys, etc.)
    #[default]
    Default,

    /// Create all specified BIP44, BIP32, and CoinJoin accounts plus all special purpose accounts
    ///
    /// # Arguments
    /// * First parameter: Set of BIP44 account indices to create
    /// * Second parameter: Set of BIP32 account indices to create
    /// * Third parameter: Set of CoinJoin account indices to create
    /// * Fourth parameter: Set of identity top-up registration indices to create
    /// * Fifth parameter: Set of PlatformPayment account specs to create
    AllAccounts(
        WalletAccountCreationBIP44Accounts,
        WalletAccountCreationBIP32Accounts,
        WalletAccountCreationCoinjoinAccounts,
        WalletAccountCreationTopUpAccounts,
        WalletAccountCreationPlatformPaymentAccounts,
    ),

    /// Create only BIP44 accounts (no CoinJoin or special accounts), with optional
    /// identity top-up accounts for specific registrations
    ///
    /// # Arguments
    /// * Set of identity top-up registration indices (can be empty)
    BIP44AccountsOnly(WalletAccountCreationBIP44Accounts),

    /// Create specific accounts with full control over what gets created
    ///
    /// # Arguments
    /// * First: Set of BIP44 account indices
    /// * Second: Set of BIP32 account indices
    /// * Third: Set of CoinJoin account indices
    /// * Fourth: Set of identity top-up registration indices
    /// * Fifth: Set of PlatformPayment account specs to create
    /// * Sixth: Additional special account types to create (e.g., IdentityRegistration)
    SpecificAccounts(
        WalletAccountCreationBIP44Accounts,
        WalletAccountCreationBIP32Accounts,
        WalletAccountCreationCoinjoinAccounts,
        WalletAccountCreationTopUpAccounts,
        WalletAccountCreationPlatformPaymentAccounts,
        Option<Vec<AccountType>>,
    ),

    /// Create no accounts at all - useful for tests that want to manually control account creation
    None,
}

/// Why [`Wallet::upgrade_to_hd`] refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeError {
    /// Core -4: the wallet has a seed or root key already.
    #[error("the wallet has a root key already")]
    AlreadyHd,
    /// Core -4: the wallet cannot hold secret keys.
    #[error("the wallet cannot hold secret keys")]
    PrivateKeysDisabled,
    /// The wallet holds accounts, which the new seed would not derive.
    /// [`Wallet::remove_account`] takes them out.
    #[error("the wallet holds accounts of another origin")]
    HasAccounts,
    /// The phrase was refused.
    #[error(transparent)]
    Mnemonic(#[from] MnemonicError),
    /// The encrypted wallet could not be unlocked.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The passphrase was refused, or an account could not be created.
    #[error(transparent)]
    Wallet(#[from] Error),
}

impl Wallet {
    /// Create a new wallet with a randomly generated mnemonic
    ///
    /// # Arguments
    /// * `network` - Network to create accounts for
    /// * `account_creation_options` - Specifies which accounts to create during initialization
    pub fn new_random(
        network: Network,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let mnemonic = Mnemonic::generate(12, Language::English)?;
        let seed = mnemonic.to_seed("");
        let root_extended_private_key = RootExtendedPrivKey::new_master(&seed[..])?;

        let mut wallet = Self::from_wallet_type(
            network,
            WalletType::Mnemonic {
                mnemonic,
                root_extended_private_key,
            },
        );

        wallet.create_accounts_from_options(account_creation_options.clone())?;

        Ok(wallet)
    }

    /// Create a wallet from a signing wallet type with no accounts.
    ///
    /// This derives the wallet id from the root public key carried by the
    /// variant. The [`WalletType::WatchOnly`] and [`WalletType::ExternalSignable`]
    /// unit variants have no root key to derive from — use
    /// [`Wallet::new_watch_only`] or [`Wallet::new_external_signable`] for those.
    ///
    /// # Panics
    /// Panics if `wallet_type` is `WalletType::WatchOnly`, `WalletType::ExternalSignable`,
    /// `WalletType::Seedless` or `WalletType::Encrypted`, which belongs to the wallet it was
    /// encrypted in.
    pub fn from_wallet_type(network: Network, wallet_type: WalletType) -> Self {
        // Compute wallet ID from root public key
        let root_pub_key = match &wallet_type {
            WalletType::Mnemonic {
                root_extended_private_key,
                ..
            }
            | WalletType::Seed {
                root_extended_private_key,
                ..
            }
            | WalletType::ExtendedPrivKey(root_extended_private_key)
            | WalletType::MnemonicWithPassphrase {
                root_extended_private_key,
                ..
            } => root_extended_private_key.to_root_extended_pub_key(),
            WalletType::ExternalSignable
            | WalletType::WatchOnly
            | WalletType::Seedless
            | WalletType::Encrypted(_) => {
                panic!(
                    "Wallet::from_wallet_type needs a wallet type with a root key — use \
                     Wallet::new_watch_only, Wallet::new_external_signable or \
                     Wallet::new_seedless instead"
                );
            }
        };
        let wallet_id =
            Self::compute_wallet_id_from_root_extended_pub_key(&root_pub_key, Some(network));

        Self {
            network,
            wallet_id,
            wallet_type,
            accounts: AccountCollection::new(),
            imported: ImportedKeys::default(),
            stored_id: false,
        }
    }

    /// Build a watch-only wallet from its known id + pre-built accounts.
    ///
    /// Watch-only wallets carry no root key material. Every Dash derivation path
    /// (BIP44, DIP-9 identity, DIP-15 DashPay, DIP-17 platform payment) hits a
    /// hardened level before the account index, so a host-side root xpub cannot
    /// be used to expand account coverage. Supply the accounts you want to track
    /// directly via `accounts`.
    ///
    /// `wallet_id` is the stable identifier for this wallet (typically a hash
    /// derived when the wallet was first created, persisted by the caller, and
    /// fed back in at restore time).
    pub fn new_watch_only(
        network: Network,
        wallet_id: [u8; 32],
        accounts: AccountCollection,
    ) -> Self {
        Self {
            network,
            wallet_id,
            wallet_type: WalletType::WatchOnly,
            accounts,
            imported: ImportedKeys::default(),
            stored_id: false,
        }
    }

    /// Build an external-signable wallet from its known id + pre-built accounts.
    ///
    /// The external device (hardware wallet, remote signer, …) holds all key
    /// material. The host only needs per-account xpubs (for address generation)
    /// and derivation paths (to request signatures). Both are carried by
    /// `accounts`.
    ///
    /// `wallet_id` is the stable identifier for this wallet (typically a hash
    /// derived when the wallet was first created, persisted by the caller, and
    /// fed back in at restore time).
    pub fn new_external_signable(
        network: Network,
        wallet_id: [u8; 32],
        accounts: AccountCollection,
    ) -> Self {
        Self {
            network,
            wallet_id,
            wallet_type: WalletType::ExternalSignable,
            accounts,
            imported: ImportedKeys::default(),
            stored_id: false,
        }
    }

    /// Create a wallet from a mnemonic phrase
    ///
    /// # Arguments
    /// * `mnemonic` - The mnemonic phrase
    /// * `network` - Network to create accounts for
    /// * `account_creation_options` - Specifies which accounts to create during initialization
    pub fn from_mnemonic(
        mnemonic: Mnemonic,
        network: Network,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let seed = mnemonic.to_seed("");
        let root_extended_private_key = RootExtendedPrivKey::new_master(&seed[..])?;

        let mut wallet = Self::from_wallet_type(
            network,
            WalletType::Mnemonic {
                mnemonic,
                root_extended_private_key,
            },
        );

        wallet.create_accounts_from_options(account_creation_options.clone())?;

        Ok(wallet)
    }

    /// Create a wallet from a mnemonic and a BIP39 passphrase, under the mnemonic's
    /// rules ([`WalletMnemonic::to_seed`]).
    ///
    /// [`WalletMnemonic::Bip39`] with an empty passphrase gives exactly
    /// [`Wallet::from_mnemonic`]'s wallet ([`WalletType::Mnemonic`], the same bytes
    /// and wallet ID); anything else, a [`WalletMnemonic::DashCore`] with an empty
    /// passphrase included, is [`WalletType::MnemonicWithPassphrase`].
    ///
    /// # Errors
    /// `Error::InvalidMnemonic` when a BIP39 mnemonic gets a passphrase that is not
    /// UTF-8; the message names no secret.
    pub fn from_mnemonic_with_passphrase(
        mnemonic: WalletMnemonic,
        passphrase: Passphrase,
        network: Network,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        if let WalletMnemonic::Bip39(bip39) = &mnemonic {
            if passphrase.is_empty() {
                return Self::from_mnemonic(bip39.clone(), network, account_creation_options);
            }
        }
        let seed = mnemonic.to_seed(&passphrase)?;
        let root_extended_private_key = RootExtendedPrivKey::new_master(&seed[..])?;

        let mut wallet = Self::from_wallet_type(
            network,
            WalletType::MnemonicWithPassphrase {
                mnemonic,
                passphrase,
                root_extended_private_key,
            },
        );

        wallet.create_accounts_from_options(account_creation_options)?;

        Ok(wallet)
    }

    /// Parse `phrase` under `compat` and create the wallet as
    /// [`Wallet::from_mnemonic_with_passphrase`] does.
    ///
    /// # Errors
    /// `Error::InvalidMnemonic` when the phrase is refused; the message gives a
    /// position or count, never a word.
    pub fn from_phrase(
        phrase: &str,
        passphrase: Passphrase,
        compat: MnemonicCompat,
        network: Network,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let mnemonic = WalletMnemonic::parse(phrase, compat)?;
        Self::from_mnemonic_with_passphrase(mnemonic, passphrase, network, account_creation_options)
    }

    /// A wallet that can hold secret keys but has no seed (Core `createwallet blank=true`),
    /// with a random ID.
    ///
    /// # Errors
    /// The system random number generator failed.
    #[cfg(feature = "getrandom")]
    pub fn new_seedless(network: Network) -> Result<Self> {
        let mut wallet_id = [0; 32];
        getrandom::fill(&mut wallet_id)
            .map_err(|_| Error::InvalidState("random number generator failed".into()))?;
        Ok(Self::new_seedless_with_id(network, wallet_id))
    }

    /// [`Wallet::new_seedless`] with an ID the caller chose, for a wallet that had one before.
    pub fn new_seedless_with_id(network: Network, wallet_id: [u8; 32]) -> Self {
        Self {
            network,
            wallet_id,
            wallet_type: WalletType::Seedless,
            accounts: AccountCollection::new(),
            imported: ImportedKeys::default(),
            stored_id: true,
        }
    }

    /// Core's `upgradetohd`: gives a [`WalletType::Seedless`] wallet the seed of a mnemonic, as
    /// [`Wallet::from_phrase`] would, and that wallet's accounts. The wallet keeps its ID and
    /// what was imported into it.
    ///
    /// # Errors
    /// The wallet is unchanged. In Core's order (`wallet/rpc/wallet.cpp`):
    /// `Crypto(EmptyPassphrase)` for an encrypted wallet, whose upgrade needs its passphrase,
    /// `AlreadyHd`, `PrivateKeysDisabled`, then `HasAccounts`, then a refused mnemonic.
    ///
    /// The length limit of Core's RPC for `passphrase` depends on a node option:
    /// [`core_check_passphrase`](crate::mnemonic::core_check_passphrase) is the caller's.
    pub fn upgrade_to_hd(
        &mut self,
        phrase: &str,
        compat: MnemonicCompat,
        passphrase: Passphrase,
        account_creation_options: WalletAccountCreationOptions,
    ) -> core::result::Result<(), UpgradeError> {
        if matches!(self.wallet_type, WalletType::Encrypted(_)) {
            return Err(CryptoError::EmptyPassphrase.into());
        }
        self.check_upgradable()?;
        // The seed cannot derive the accounts a caller gave the wallet, so they cannot stay
        // beside it.
        if self.accounts.count() != 0 {
            return Err(UpgradeError::HasAccounts);
        }
        let mnemonic = WalletMnemonic::parse(phrase, compat)?;
        let mut hd = self.hd_with_same_id(mnemonic, passphrase, account_creation_options)?;
        core::mem::swap(&mut self.wallet_type, &mut hd.wallet_type);
        core::mem::swap(&mut self.accounts, &mut hd.accounts);
        self.stored_id = true;
        Ok(())
    }

    /// The wallet of `mnemonic`, under this wallet's ID, which its accounts carry too.
    pub(super) fn hd_with_same_id(
        &self,
        mnemonic: WalletMnemonic,
        passphrase: Passphrase,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let none = WalletAccountCreationOptions::None;
        let mut hd = Self::from_mnemonic_with_passphrase(mnemonic, passphrase, self.network, none)?;
        hd.wallet_id = self.wallet_id;
        hd.create_accounts_from_options(account_creation_options)?;
        Ok(hd)
    }

    /// Core's first checks in `upgradetohd`: only a seedless wallet can get a seed.
    pub(super) fn check_upgradable(&self) -> core::result::Result<(), UpgradeError> {
        match &self.wallet_type {
            WalletType::Seedless => Ok(()),
            WalletType::Encrypted(encrypted) if encrypted.kind == SecretKind::Seedless => Ok(()),
            WalletType::WatchOnly | WalletType::ExternalSignable => {
                Err(UpgradeError::PrivateKeysDisabled)
            }
            WalletType::Mnemonic {
                ..
            }
            | WalletType::Seed {
                ..
            }
            | WalletType::ExtendedPrivKey(_)
            | WalletType::MnemonicWithPassphrase {
                ..
            }
            | WalletType::Encrypted(_) => Err(UpgradeError::AlreadyHd),
        }
    }

    /// Create a watch-only or externally signable wallet from an extended public key.
    ///
    /// This is a thin adapter that hashes `master_xpub` into a stable wallet id
    /// and delegates to [`Wallet::new_watch_only`] or
    /// [`Wallet::new_external_signable`]. The xpub itself is **not** retained on
    /// the wallet — watch-only and external-signable wallets do not need a root
    /// key at rest (see the rationale on [`WalletType::WatchOnly`]).
    ///
    /// Prefer the new `new_*` constructors when you already know the wallet id
    /// (e.g. restoring from persistence).
    ///
    /// # Arguments
    /// * `master_xpub` - The master extended public key. Used only to derive the
    ///   wallet id; not retained.
    /// * `accounts` - Pre-created account collections. Since these wallet types
    ///   cannot derive private keys, all accounts must be provided with their
    ///   extended public keys already initialized.
    /// * `can_sign_externally` - If true, builds an externally signable wallet
    ///   (signing delegated to a hardware device or remote signer). If false,
    ///   builds a pure watch-only wallet.
    pub fn from_xpub(
        master_xpub: ExtendedPubKey,
        accounts: AccountCollection,
        can_sign_externally: bool,
    ) -> Result<Self> {
        let root_extended_public_key = RootExtendedPubKey::from_extended_pub_key(&master_xpub);
        let wallet_id = Self::compute_wallet_id_from_root_extended_pub_key(
            &root_extended_public_key,
            Some(master_xpub.network),
        );
        let wallet = if can_sign_externally {
            Self::new_external_signable(master_xpub.network, wallet_id, accounts)
        } else {
            Self::new_watch_only(master_xpub.network, wallet_id, accounts)
        };
        Ok(wallet)
    }

    /// Create an external signable wallet from an extended public key.
    ///
    /// Thin adapter around [`Wallet::new_external_signable`] that derives the
    /// wallet id from `master_xpub`. The xpub itself is not retained.
    ///
    /// # Arguments
    /// * `master_xpub` - The master extended public key. Used only to derive the
    ///   wallet id; not retained.
    /// * `accounts` - Pre-created account collections with xpubs from the
    ///   external signing device.
    pub fn from_external_signable(
        master_xpub: ExtendedPubKey,
        accounts: AccountCollection,
    ) -> Result<Self> {
        let root_extended_public_key = RootExtendedPubKey::from_extended_pub_key(&master_xpub);
        let wallet_id = Self::compute_wallet_id_from_root_extended_pub_key(
            &root_extended_public_key,
            Some(master_xpub.network),
        );
        Ok(Self::new_external_signable(master_xpub.network, wallet_id, accounts))
    }

    /// Create a wallet from seed bytes
    ///
    /// # Arguments
    /// * `seed` - The seed bytes
    /// * `network` - Network to create accounts for
    /// * `account_creation_options` - Specifies which accounts to create during initialization
    pub fn from_seed(
        seed: Seed,
        network: Network,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let root_extended_private_key = RootExtendedPrivKey::new_master(seed.as_slice())?;

        let mut wallet = Self::from_wallet_type(
            network,
            WalletType::Seed {
                seed,
                root_extended_private_key,
            },
        );

        wallet.create_accounts_from_options(account_creation_options.clone())?;

        Ok(wallet)
    }

    /// Create a wallet from an extended private key
    ///
    /// # Arguments
    /// * `master_key` - The extended private key
    /// * `account_creation_options` - Specifies which accounts to create during initialization
    pub fn from_extended_key(
        master_key: ExtendedPrivKey,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<Self> {
        let root_extended_private_key = RootExtendedPrivKey::from_extended_priv_key(&master_key);
        let mut wallet = Self::from_wallet_type(
            master_key.network,
            WalletType::ExtendedPrivKey(root_extended_private_key),
        );

        wallet.create_accounts_from_options(account_creation_options.clone())?;

        Ok(wallet)
    }
}
