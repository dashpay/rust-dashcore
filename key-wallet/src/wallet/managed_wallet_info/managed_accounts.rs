//! Managed account creation methods for ManagedWalletInfo
//!
//! This module contains the implementation of ManagedAccountOperations trait for ManagedWalletInfo.

use super::{managed_account_operations::ManagedAccountOperations, ManagedWalletInfo};
use crate::account::account_collection::PlatformPaymentAccountKey;
#[cfg(feature = "bls")]
use crate::account::BLSAccount;
#[cfg(feature = "eddsa")]
use crate::account::EdDSAAccount;
use crate::account::{Account, AccountType, ManagedCoreFundsAccount};
use crate::bip32::ExtendedPubKey;
use crate::error::{Error, Result};
use crate::managed_account::managed_account_collection::ManagedAccountCollection;
#[cfg(any(feature = "bls", feature = "eddsa"))]
use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::managed_account::{ManagedCoreKeysAccount, OwnedManagedCoreAccount};
use crate::wallet::Wallet;

/// Wrap an [`Account`] as the right [`OwnedManagedCoreAccount`] variant for
/// its [`AccountType`] — funds-bearing for Standard / CoinJoin / DashPay,
/// keys-only for identity / asset-lock / provider variants.
fn owned_from_account(account: &Account) -> Result<OwnedManagedCoreAccount> {
    match account.account_type {
        AccountType::Standard {
            ..
        }
        | AccountType::CoinJoin {
            ..
        }
        | AccountType::DashpayReceivingFunds {
            ..
        }
        | AccountType::DashpayExternalAccount {
            ..
        } => ManagedCoreFundsAccount::from_account(account).map(Into::into),
        _ => ManagedCoreKeysAccount::from_account(account).map(Into::into),
    }
}

impl ManagedAccountOperations for ManagedWalletInfo {
    /// Add a new managed account from an existing wallet account
    ///
    /// This creates a ManagedAccount wrapper around an existing Account in the wallet.
    ///
    /// # Arguments
    /// * `wallet` - The wallet containing the account
    /// * `account_type` - The type of account to manage
    ///
    /// # Returns
    /// Ok(()) if the managed account was successfully added
    fn add_managed_account(&mut self, wallet: &Wallet, account_type: AccountType) -> Result<()> {
        // Validate network consistency
        if wallet.network != self.network {
            return Err(Error::InvalidParameter(
                format!(
                    "Network mismatch: wallet network {:?} does not match managed wallet info network {:?}",
                    wallet.network,
                    self.network)
                )
            );
        }
        let account = wallet.accounts.account_of_type(account_type).ok_or_else(|| {
            Error::InvalidParameter(format!(
                "Account type {:?} not found for network {:?}",
                account_type, wallet.network
            ))
        })?;

        let network = self.network;
        let already_exists = || {
            Error::InvalidParameter(format!(
                "Managed account type {:?} already exists for network {:?}",
                account_type, network
            ))
        };

        if let AccountType::PlatformPayment {
            account: account_index,
            key_class,
        } = account_type
        {
            if self.has_platform_payment_account(account_index, key_class) {
                return Err(already_exists());
            }
            let key = PlatformPaymentAccountKey {
                account: account_index,
                key_class,
            };
            let platform_account =
                ManagedAccountCollection::create_managed_platform_account_from_account(
                    account, &key,
                )?;
            // Platform payment addresses are never matched against core blocks, so the
            // sync checkpoint has nothing to rescan for them.
            self.accounts.insert_platform_account(platform_account);
            return Ok(());
        }

        // Wrap as the right managed-account variant for the account type.
        let managed_account = owned_from_account(account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_account_type()) {
            return Err(already_exists());
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }

    fn add_managed_account_from_xpub(
        &mut self,
        account_type: AccountType,
        account_xpub: ExtendedPubKey,
    ) -> Result<()> {
        // Verify network matches
        if account_xpub.network != self.network {
            return Err(Error::InvalidParameter(format!(
                "Network mismatch: expected {:?}, got {:?}",
                self.network, account_xpub.network
            )));
        }

        // Create an Account with no wallet ID (standalone managed account)
        let account = Account::new(None, account_type, account_xpub, self.network)?;

        // Wrap as the right managed-account variant for the account type.
        let managed_account = owned_from_account(&account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_account_type()) {
            return Err(Error::InvalidParameter(format!(
                "Managed account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }

    #[cfg(feature = "bls")]
    fn add_managed_bls_account(
        &mut self,
        wallet: &Wallet,
        account_type: AccountType,
    ) -> Result<()> {
        // Validate network consistency
        if wallet.network != self.network {
            return Err(Error::InvalidParameter(format!(
                "Network mismatch: wallet network {:?} does not match managed wallet info network {:?}",
                wallet.network,
                self.network
            )));
        }

        // Validate account type
        if !matches!(account_type, AccountType::ProviderOperatorKeys) {
            return Err(Error::InvalidParameter(
                "BLS accounts can only be ProviderOperatorKeys".to_string(),
            ));
        }

        let bls_account = wallet.accounts.bls_account_of_type(account_type).ok_or_else(|| {
            Error::InvalidParameter(format!(
                "BLS account type {:?} not found for network {:?}",
                account_type, wallet.network
            ))
        })?;

        // ProviderOperatorKeys is always a keys-only variant.
        let managed_account = ManagedCoreKeysAccount::from_bls_account(bls_account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_type()) {
            return Err(Error::InvalidParameter(format!(
                "Managed BLS account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }

    #[cfg(feature = "bls")]
    fn add_managed_bls_account_from_public_key(
        &mut self,
        account_type: AccountType,
        bls_public_key: [u8; 48],
    ) -> Result<()> {
        // Validate account type
        if !matches!(account_type, AccountType::ProviderOperatorKeys) {
            return Err(Error::InvalidParameter(
                "BLS accounts can only be ProviderOperatorKeys".to_string(),
            ));
        }

        // Create a BLS account with no wallet ID (standalone managed account)
        let bls_account =
            BLSAccount::from_public_key_bytes(None, account_type, bls_public_key, self.network)?;

        // ProviderOperatorKeys is always a keys-only variant.
        let managed_account = ManagedCoreKeysAccount::from_bls_account(&bls_account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_type()) {
            return Err(Error::InvalidParameter(format!(
                "Managed BLS account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }

    #[cfg(feature = "eddsa")]
    fn add_managed_eddsa_account(
        &mut self,
        wallet: &Wallet,
        account_type: AccountType,
    ) -> Result<()> {
        // Validate network consistency
        if wallet.network != self.network {
            return Err(Error::InvalidParameter(format!(
                "Network mismatch: wallet network {:?} does not match managed wallet info network {:?}",
                wallet.network,
                self.network
            )));
        }

        // Validate account type
        if !matches!(account_type, AccountType::ProviderPlatformKeys) {
            return Err(Error::InvalidParameter(
                "EdDSA accounts can only be ProviderPlatformKeys".to_string(),
            ));
        }

        let eddsa_account =
            wallet.accounts.eddsa_account_of_type(account_type).ok_or_else(|| {
                Error::InvalidParameter(format!(
                    "EdDSA account type {:?} not found for network {:?}",
                    account_type, wallet.network
                ))
            })?;

        // ProviderPlatformKeys is always a keys-only variant.
        let managed_account = ManagedCoreKeysAccount::from_eddsa_account(eddsa_account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_type()) {
            return Err(Error::InvalidParameter(format!(
                "Managed EdDSA account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }

    #[cfg(feature = "eddsa")]
    fn add_managed_eddsa_account_from_public_key(
        &mut self,
        account_type: AccountType,
        ed25519_public_key: [u8; 32],
    ) -> Result<()> {
        // Validate account type
        if !matches!(account_type, AccountType::ProviderPlatformKeys) {
            return Err(Error::InvalidParameter(
                "EdDSA accounts can only be ProviderPlatformKeys".to_string(),
            ));
        }

        // Create an EdDSA account with no wallet ID (standalone managed account)
        let eddsa_account = EdDSAAccount::from_public_key_bytes(
            None,
            account_type,
            ed25519_public_key,
            self.network,
        )?;

        // Create the ManagedAccount from the EdDSA Account
        // ProviderPlatformKeys is always a keys-only variant.
        let managed_account = ManagedCoreKeysAccount::from_eddsa_account(&eddsa_account)?;

        // Check if managed account already exists
        if self.accounts.contains_managed_account_type(managed_account.managed_type()) {
            return Err(Error::InvalidParameter(format!(
                "Managed EdDSA account type {:?} already exists for network {:?}",
                account_type, self.network
            )));
        }

        // Insert into the collection
        self.accounts.insert(managed_account)?;
        // A newly added account has no filter coverage, so the sync certificate
        // must be invalidated or pruning could reopen #649 for its coins.
        self.rewind_sync_checkpoint_for_new_account();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::Wallet;
    use crate::ChildIndex;
    use crate::Network;

    #[test]
    fn test_add_managed_account() {
        // Create a test wallet without BLS accounts to avoid that complexity
        let mut wallet = Wallet::new_random(
            Network::Testnet,
            crate::wallet::initialization::WalletAccountCreationOptions::None,
        )
        .unwrap();

        // Add a standard account to the wallet at index 0
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::ZERO,
                    standard_account_type: crate::account::StandardAccountType::BIP44Account,
                },
                None,
            )
            .unwrap();

        // Create managed wallet info - this will NOT automatically add the wallet's accounts
        let mut managed_info = ManagedWalletInfo::new(Network::Testnet, wallet.wallet_id);

        // The managed_info should be empty initially
        assert!(managed_info.accounts.is_empty());

        // Now add the account from the wallet to the managed info
        let account_type = AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type: crate::account::StandardAccountType::BIP44Account,
        };

        // Add a managed account
        let result = managed_info.add_managed_account(&wallet, account_type);
        assert!(result.is_ok(), "Failed to add managed account: {:?}", result);

        // Verify it was added - direct access to accounts collection
        assert!(managed_info.accounts.standard_bip44_accounts.contains_key(&ChildIndex::ZERO));

        // Try to add the same account again - should fail
        let result = managed_info.add_managed_account(&wallet, account_type);
        assert!(result.is_err());

        // Add a different account (index 1) - should succeed
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::new_const(1),
                    standard_account_type: crate::account::StandardAccountType::BIP44Account,
                },
                None,
            )
            .unwrap();

        let account_type_2 = AccountType::Standard {
            index: ChildIndex::new_const(1),
            standard_account_type: crate::account::StandardAccountType::BIP44Account,
        };

        let result = managed_info.add_managed_account(&wallet, account_type_2);
        assert!(result.is_ok(), "Failed to add second managed account: {:?}", result);

        // Verify both accounts exist
        assert!(managed_info.accounts.standard_bip44_accounts.contains_key(&ChildIndex::ZERO));
        assert!(managed_info
            .accounts
            .standard_bip44_accounts
            .contains_key(&ChildIndex::new_const(1)));
    }
}
