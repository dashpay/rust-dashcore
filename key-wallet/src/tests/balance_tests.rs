//! Tests for `update_balance` and `computed_balance` UTXO categorization.

use crate::managed_account::ManagedCoreFundsAccount;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use crate::wallet::managed_wallet_info::ManagedWalletInfo;
use crate::{Utxo, WalletCoreBalance};

#[test]
fn test_balance_with_mixed_utxo_types() {
    let mut wallet_info = ManagedWalletInfo::dummy(1);
    let mut account = ManagedCoreFundsAccount::dummy_bip44();

    // Regular confirmed UTXO
    let utxo1 = Utxo::dummy(1, 100_000, 1000, false, true);
    account.utxos.insert(utxo1.outpoint, utxo1);
    // Mature coinbase (100+ confirmations at height 1100)
    let utxo2 = Utxo::dummy(2, 10_000_000, 1000, true, true);
    account.utxos.insert(utxo2.outpoint, utxo2);
    // Immature coinbase (<100 confirmations at height 1100)
    let utxo3 = Utxo::dummy(3, 20_000_000, 1050, true, true);
    account.utxos.insert(utxo3.outpoint, utxo3);
    let expected = WalletCoreBalance::new(10_100_000, 0, 20_000_000, 0);
    assert_eq!(account.computed_balance(1100), expected);
    assert_eq!(account.balance, WalletCoreBalance::default());
    wallet_info.accounts.insert(account).unwrap();

    assert_eq!(wallet_info.balance, WalletCoreBalance::default());
    wallet_info.update_last_processed_height(1100);
    assert_eq!(wallet_info.balance, expected);
}

#[test]
fn test_coinbase_maturity_boundary() {
    let mut wallet_info = ManagedWalletInfo::dummy(2);
    let mut account = ManagedCoreFundsAccount::dummy_bip44();

    // Coinbase at height 1000
    let utxo = Utxo::dummy(1, 50_000_000, 1000, true, true);
    account.utxos.insert(utxo.outpoint, utxo);
    wallet_info.accounts.insert(account).unwrap();

    assert_eq!(wallet_info.balance, WalletCoreBalance::default());
    // 99 confirmations: immature
    wallet_info.update_last_processed_height(1099);
    let expected_immature = WalletCoreBalance::new(0, 0, 50_000_000, 0);
    assert_eq!(wallet_info.balance, expected_immature);

    // 100 confirmations: mature
    wallet_info.update_last_processed_height(1100);
    let expected_mature = WalletCoreBalance::new(50_000_000, 0, 0, 0);
    assert_eq!(wallet_info.balance, expected_mature);
}

#[test]
fn test_locked_utxos_in_locked_balance() {
    let mut wallet_info = ManagedWalletInfo::dummy(3);
    let mut account = ManagedCoreFundsAccount::dummy_bip44();

    let utxo = Utxo::dummy(1, 100_000, 1000, false, true);
    let outpoint = utxo.outpoint;
    account.utxos.insert(utxo.outpoint, utxo);
    wallet_info.accounts.insert(account).unwrap();

    assert_eq!(wallet_info.balance, WalletCoreBalance::default());
    wallet_info.update_last_processed_height(1100);
    assert_eq!(wallet_info.balance, WalletCoreBalance::new(100_000, 0, 0, 0));

    // A held coin is locked through the wallet's lock set, which moves its
    // value to the locked bucket.
    assert!(wallet_info.lock_outpoint(outpoint));
    let expected = WalletCoreBalance::new(0, 0, 0, 100_000);
    assert_eq!(wallet_info.balance, expected);
}

#[test]
fn test_unconfirmed_utxos_in_unconfirmed_balance() {
    let mut wallet_info = ManagedWalletInfo::dummy(4);
    let mut account = ManagedCoreFundsAccount::dummy_bip44();

    let utxo = Utxo::dummy(1, 100_000, 0, false, false);
    account.utxos.insert(utxo.outpoint, utxo);
    wallet_info.accounts.insert(account).unwrap();

    assert_eq!(wallet_info.balance, WalletCoreBalance::default());
    wallet_info.update_last_processed_height(1100);
    let expected = WalletCoreBalance::new(0, 100_000, 0, 0);
    assert_eq!(wallet_info.balance, expected);
}

/// Each payment is at most `MAX_MONEY`, but nothing bounds how many payments a peer sends.
#[test]
fn every_bucket_stops_at_u64_max() {
    const HALF: u64 = u64::MAX / 2 + 1;
    let cases = [
        // (coinbase, confirmed, locked, expected)
        (false, true, false, WalletCoreBalance::new(u64::MAX, 0, 0, 0)),
        (false, false, false, WalletCoreBalance::new(0, u64::MAX, 0, 0)),
        (true, true, false, WalletCoreBalance::new(0, 0, u64::MAX, 0)),
        (false, true, true, WalletCoreBalance::new(0, 0, 0, u64::MAX)),
    ];
    for (coinbase, confirmed, locked, expected) in cases {
        let mut account = ManagedCoreFundsAccount::dummy_bip44();
        for mut utxo in Utxo::dummy_batch(1..3, HALF, 1000, coinbase, confirmed) {
            utxo.is_locked = locked;
            account.utxos.insert(utxo.outpoint, utxo);
        }
        account.update_balance(1001);
        assert_eq!(account.balance, expected);
        assert_eq!(account.balance.total(), u64::MAX);
    }
}
