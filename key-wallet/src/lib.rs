//! Key Wallet Library
//!
//! This library provides key derivation and wallet functionality for Dash,
//! including BIP32 hierarchical deterministic wallets, BIP39 mnemonic support,
//! and Dash-specific derivation paths (DIP9).

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

#[cfg(test)]
#[macro_use]
mod test_macros;

#[cfg(test)]
mod address_metadata_tests;
#[cfg(test)]
#[allow(deprecated)]
mod mnemonic_tests;
#[cfg(test)]
#[allow(deprecated)]
mod tests;
#[cfg(test)]
mod wallet_comprehensive_tests;

pub mod account;
pub mod bip32;
pub mod crypto;
pub mod derivation;
#[cfg(feature = "bls")]
pub mod derivation_bls_bip32;
pub mod derivation_hardened;
pub mod derivation_p384;
#[cfg(feature = "eddsa")]
pub mod derivation_slip10;
pub mod dip9;
pub mod error;
pub mod managed_account;
pub mod message;
pub mod mnemonic;
pub mod secret;
pub mod seed;
pub mod signer;
pub mod transaction_checking;
pub mod utxo;
pub mod wallet;

pub use dashcore;

pub use account::{Account, AccountCollection, AccountType};
pub use bip32::{ChildIndex, ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey};
pub use dashcore::Network;
pub use dashcore::{Address, AddressType};
pub use derivation::{DerivationStrategy, KeyDerivation};
pub use dip9::{
    DerivationPathReference, DerivationPathType, HardenedKeyPath, HardenedKeyType, P384KeyPath,
};
pub use error::{Error, Result};
pub use managed_account::address_pool::{AddressInfo, AddressPool, KeySource};
pub use managed_account::managed_account_type::ManagedAccountType;
pub use managed_account::managed_platform_account::ManagedPlatformAccount;
pub use managed_account::platform_address::PlatformP2PKHAddress;
pub use managed_account::ReservationToken;
pub use mnemonic::{Language, Mnemonic};
pub use secret::{Passphrase, SecretBytes};
pub use seed::Seed;
pub use signer::{ExtendedPubKeySigner, Signer, SignerMethod, TransactionCategory};
pub use utxo::Utxo;
pub use wallet::{balance::WalletCoreBalance, Wallet};

/// Re-export commonly used types
pub mod prelude {
    pub use super::{
        Address, AddressType, ChildNumber, DerivationPath, Error, ExtendedPrivKey, ExtendedPubKey,
        KeyDerivation, Language, Mnemonic, Result,
    };
    pub use dashcore::prelude::*;
}
