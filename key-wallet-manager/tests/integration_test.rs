//! Integration tests for the wallet manager
//!
//! These tests verify that the high-level wallet management functionality
//! works correctly with the low-level key-wallet primitives.

use key_wallet::account::StandardAccountType;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::{ManagedAccountOperations, ManagedWalletInfo};
use key_wallet::{mnemonic::Language, Mnemonic, Network};
use key_wallet::{AccountType, ChildIndex};
use key_wallet_manager::WalletInterface;
use key_wallet_manager::{WalletError, WalletManager};

#[test]
fn test_wallet_manager_creation() {
    // Create a wallet manager
    let manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // WalletManager::new returns Self, not Result
    assert_eq!(manager.last_processed_height(), 0);
    assert_eq!(manager.wallet_count(), 0); // No wallets created yet
}

#[test]
fn test_wallet_manager_from_mnemonic() {
    // Create from a test mnemonic
    let mnemonic = Mnemonic::generate(12, Language::English).unwrap();
    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Create a wallet from mnemonic
    let wallet_result = manager.create_wallet_from_mnemonic(
        &mnemonic.to_string(),
        0,
        WalletAccountCreationOptions::Default,
    );
    assert!(wallet_result.is_ok(), "Failed to create wallet: {:?}", wallet_result);
    assert_eq!(manager.wallet_count(), 1);
}

#[test]
fn test_wallet_manager_from_non_english_mnemonic() {
    // The mnemonic parse used to hardcode English; a French phrase (with
    // non-ASCII words) must create a wallet too, with language auto-detected,
    // on both network configurations.
    let mnemonic = Mnemonic::generate(12, Language::French).unwrap();
    for network in [Network::Mainnet, Network::Testnet] {
        let mut manager = WalletManager::<ManagedWalletInfo>::new(network);

        let wallet_result = manager.create_wallet_from_mnemonic(
            &mnemonic.to_string(),
            0,
            WalletAccountCreationOptions::Default,
        );
        assert!(
            wallet_result.is_ok(),
            "Failed to create French-mnemonic wallet on {network:?}: {wallet_result:?}"
        );
        assert_eq!(manager.wallet_count(), 1);
    }
}

#[test]
fn test_account_management() {
    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Create a wallet first
    let wallet_result =
        manager.create_wallet_with_random_mnemonic(WalletAccountCreationOptions::Default);
    assert!(wallet_result.is_ok(), "Failed to create wallet: {:?}", wallet_result);
    let wallet_id = wallet_result.unwrap();

    // Add accounts to the wallet
    // Note: Index 0 already exists from wallet creation, so use index 1
    let generation_before = manager.wallet_account_generation(&wallet_id);
    let result = manager.create_account(
        &wallet_id,
        key_wallet::AccountType::Standard {
            index: ChildIndex::new_const(1),
            standard_account_type: key_wallet::account::StandardAccountType::BIP44Account,
        },
        None,
    );
    assert!(result.is_ok());

    // Get accounts from wallet - Default creates 11 accounts (including PlatformPayment), plus the one we added
    let accounts = manager.get_accounts(&wallet_id);
    assert!(accounts.is_ok());
    assert_eq!(accounts.unwrap().len(), 12); // 11 from Default + 1 we added

    let info = manager.get_wallet_info(&wallet_id).unwrap();
    assert!(info.accounts().standard_bip44_accounts.contains_key(&ChildIndex::new_const(1)));
    assert!(manager.wallet_account_generation(&wallet_id) > generation_before);

    // A Platform payment account registers without a rescan.
    let generation_before = manager.wallet_account_generation(&wallet_id);
    let platform_account = ChildIndex::new_const(1);
    manager
        .create_account(
            &wallet_id,
            AccountType::PlatformPayment {
                account: platform_account,
                key_class: ChildIndex::ZERO,
            },
            None,
        )
        .unwrap();
    let info = manager.get_wallet_info(&wallet_id).unwrap();
    assert!(info.has_platform_payment_account(platform_account, ChildIndex::ZERO));
    assert_eq!(manager.wallet_account_generation(&wallet_id), generation_before);

    // An account the info already manages cannot be registered, so the wallet must stay as it was.
    let taken = AccountType::Standard {
        index: ChildIndex::new_const(2),
        standard_account_type: StandardAccountType::BIP44Account,
    };
    let mut foreign_xpub = || {
        let other = manager
            .create_wallet_with_random_mnemonic(WalletAccountCreationOptions::Default)
            .unwrap();
        manager.get_wallet(&other).unwrap().accounts.all_accounts()[0].account_xpub
    };
    let (xpub, reused_xpub) = (foreign_xpub(), foreign_xpub());
    let wallet = manager.get_wallet(&wallet_id).unwrap();
    let account_count = wallet.accounts.all_accounts().len();
    manager
        .get_wallet_info_mut(&wallet_id)
        .unwrap()
        .add_managed_account_from_xpub(taken, xpub)
        .unwrap();
    let result = manager.create_account(&wallet_id, taken, None);
    assert!(matches!(result, Err(WalletError::AccountCreation(_))), "got {result:?}");
    let wallet = manager.get_wallet(&wallet_id).unwrap();
    assert!(wallet.accounts.account_of_type(taken).is_none());
    assert_eq!(wallet.accounts.all_accounts().len(), account_count);

    // An xpub a managed-only account watches cannot be added again under another index.
    let standard = |index| AccountType::Standard {
        index: ChildIndex::new_const(index),
        standard_account_type: StandardAccountType::BIP44Account,
    };
    manager
        .get_wallet_info_mut(&wallet_id)
        .unwrap()
        .add_managed_account_from_xpub(standard(3), reused_xpub)
        .unwrap();
    let result = manager.create_account(&wallet_id, standard(4), Some(reused_xpub));
    assert!(matches!(result, Err(WalletError::AccountCreation(_))), "got {result:?}");
    let wallet = manager.get_wallet(&wallet_id).unwrap();
    assert!(wallet.accounts.account_of_type(standard(4)).is_none());
    assert_eq!(wallet.accounts.all_accounts().len(), account_count);
}

#[test]
fn test_address_generation() {
    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Create a wallet first
    let wallet_result =
        manager.create_wallet_with_random_mnemonic(WalletAccountCreationOptions::Default);
    assert!(wallet_result.is_ok(), "Failed to create wallet: {:?}", wallet_result);
    let wallet_id = wallet_result.unwrap();

    // The wallet should already have account 0 from creation

    // Test address generation - it may be missing if accounts aren't initialized
    let address1 = manager.next_receive_address(
        &wallet_id,
        ChildIndex::ZERO,
        AccountTypePreference::BIP44,
        false,
    );
    assert!(address1.is_some(), "Failed to generate receive address: {:?}", address1);

    let change = manager.next_change_address(
        &wallet_id,
        ChildIndex::ZERO,
        AccountTypePreference::BIP44,
        false,
    );
    assert!(change.is_some(), "Failed to generate change: {:?}", change);
}

#[test]
fn test_utxo_management() {
    // Unused imports removed - UTXOs are created by processing transactions

    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Create a wallet first
    let wallet_result =
        manager.create_wallet_with_random_mnemonic(WalletAccountCreationOptions::Default);
    assert!(wallet_result.is_ok(), "Failed to create wallet: {:?}", wallet_result);
    let wallet_id = wallet_result.unwrap();

    // For UTXO management, we need to process transactions that create UTXOs
    // The WalletManager doesn't have an add_utxo method directly
    // Instead, UTXOs are created by processing transactions

    let utxos = manager.wallet_utxos(&wallet_id);
    assert!(utxos.is_ok());
    // Initially empty
    assert_eq!(utxos.unwrap().len(), 0);

    let balance = manager.get_wallet_balance(&wallet_id);
    assert!(balance.is_ok());
    assert_eq!(balance.unwrap().total(), 0);
}

#[test]
fn test_balance_calculation() {
    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Create a wallet first
    let wallet_result =
        manager.create_wallet_with_random_mnemonic(WalletAccountCreationOptions::Default);
    assert!(wallet_result.is_ok(), "Failed to create wallet: {:?}", wallet_result);
    let wallet_id = wallet_result.unwrap();

    // For balance testing, we would need to process transactions
    // The WalletManager doesn't have add_utxo directly

    // Check wallet balance (should be 0 initially)
    let balance = manager.get_wallet_balance(&wallet_id);
    assert!(balance.is_ok());
    assert_eq!(balance.unwrap().total(), 0);

    // Check global balance
    let total = manager.get_total_balance();
    assert_eq!(total, 0);
}

#[test]
fn test_block_height_tracking() {
    let mut manager = WalletManager::<ManagedWalletInfo>::new(Network::Testnet);

    // Initial state with no wallets
    assert_eq!(manager.last_processed_height(), 0);
    assert_eq!(manager.synced_height(), 0);

    let mnemonic1 = Mnemonic::generate(12, Language::English).unwrap();
    let wallet_id1 = manager
        .create_wallet_from_mnemonic(
            &mnemonic1.to_string(),
            0,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();

    let mnemonic2 = Mnemonic::generate(12, Language::English).unwrap();
    let wallet_id2 = manager
        .create_wallet_from_mnemonic(
            &mnemonic2.to_string(),
            5000,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();

    assert_eq!(manager.wallet_count(), 2);

    // wallet1 was created with birth_height = 0 so its sync checkpoint stays at 0;
    // wallet2 was created with birth_height = 5000 and is seeded to birth_height - 1.
    let wallet_info1 = manager.get_wallet_info(&wallet_id1).unwrap();
    let wallet_info2 = manager.get_wallet_info(&wallet_id2).unwrap();
    assert_eq!(wallet_info1.last_processed_height(), 0);
    assert_eq!(wallet_info1.synced_height(), 0);
    assert_eq!(wallet_info2.last_processed_height(), 4999);
    assert_eq!(wallet_info2.synced_height(), 4999);
    // Manager aggregates: synced_height is the min, last_processed_height is the max.
    assert_eq!(manager.synced_height(), 0);
    assert_eq!(manager.last_processed_height(), 4999);

    // Per-wallet last-processed updates only touch the addressed wallet.
    manager.update_wallet_last_processed_height(&wallet_id1, 12345);
    assert_eq!(manager.last_processed_height(), 12345);
    let wallet_info1 = manager.get_wallet_info(&wallet_id1).unwrap();
    let wallet_info2 = manager.get_wallet_info(&wallet_id2).unwrap();
    assert_eq!(wallet_info1.last_processed_height(), 12345);
    assert_eq!(wallet_info2.last_processed_height(), 4999);

    // Per-wallet synced-height updates only touch the addressed wallet.
    manager.update_wallet_synced_height(&wallet_id1, 12000);
    let wallet_info1 = manager.get_wallet_info(&wallet_id1).unwrap();
    let wallet_info2 = manager.get_wallet_info(&wallet_id2).unwrap();
    assert_eq!(wallet_info1.synced_height(), 12000);
    assert_eq!(wallet_info2.synced_height(), 4999);
    // Aggregate `synced_height()` is `min` across wallets, so wallet 2 holds it at 4999.
    assert_eq!(manager.synced_height(), 4999);

    // Advance wallet 2 too. Aggregate min jumps to wallet 2's new value.
    manager.update_wallet_synced_height(&wallet_id2, 11000);
    assert_eq!(manager.synced_height(), 11000);

    // Wallets advance independently. Aggregate `last_processed_height()` is `max`.
    manager.update_wallet_last_processed_height(&wallet_id2, 25000);
    let wallet_info1 = manager.get_wallet_info(&wallet_id1).unwrap();
    let wallet_info2 = manager.get_wallet_info(&wallet_id2).unwrap();
    assert_eq!(wallet_info1.last_processed_height(), 12345);
    assert_eq!(wallet_info2.last_processed_height(), 25000);
    assert_eq!(manager.last_processed_height(), 25000);

    // Per-wallet updates are monotonic. Values below the current are ignored.
    manager.update_wallet_last_processed_height(&wallet_id2, 10);
    manager.update_wallet_synced_height(&wallet_id2, 10);
    let wallet_info2 = manager.get_wallet_info(&wallet_id2).unwrap();
    assert_eq!(wallet_info2.last_processed_height(), 25000);
    assert_eq!(wallet_info2.synced_height(), 11000);

    // `wallets_behind(height)` lists wallets with `synced_height < height`.
    let behind_at_12500 = manager.wallets_behind(12500);
    assert!(behind_at_12500.contains(&wallet_id1));
    assert!(behind_at_12500.contains(&wallet_id2));
    // A wallet at exactly `height` is not behind. wallet_id1 sits at 12000,
    // wallet_id2 sits at 11000.
    let behind_at_12000 = manager.wallets_behind(12000);
    assert!(!behind_at_12000.contains(&wallet_id1));
    assert!(behind_at_12000.contains(&wallet_id2));
    let behind_at_500 = manager.wallets_behind(500);
    assert!(behind_at_500.is_empty());
}
