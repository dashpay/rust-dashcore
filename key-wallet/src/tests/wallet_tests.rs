//! Comprehensive tests for wallet functionality
//!
//! Tests wallet creation, initialization, recovery, and management.

use crate::account::account_collection::AccountCollection;
use crate::account::{AccountType, StandardAccountType};
use crate::mnemonic::Mnemonic;
use crate::seed::Seed;
use crate::wallet::root_extended_keys::RootExtendedPrivKey;
use crate::wallet::{Wallet, WalletType};
use crate::ChildIndex;
use crate::Network;
use crate::{Error, P384KeyPath, PostQuantumKeyPath, PostQuantumKeyType};
use hex_conservative::DisplayHex;

/// Known test mnemonic for deterministic testing
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// `m/"DIP-0009"/"1"/"5"/"0"/"1"/"5"/"ML-DSA-65"/"2"`, pinned in `derivation_slip27`.
fn post_quantum_identity_key_path() -> PostQuantumKeyPath {
    PostQuantumKeyPath::identity_authentication(
        Network::Testnet,
        PostQuantumKeyType::MlDsa65,
        ChildIndex::new_const(1),
        ChildIndex::new_const(2),
    )
}

/// `m/9'/1'/5'/0'/10'/1'/2'` in the P-384 tree, pinned in `derivation_p384`.
fn p384_identity_key_path() -> P384KeyPath {
    P384KeyPath::identity_authentication(
        Network::Testnet,
        ChildIndex::new_const(1),
        ChildIndex::new_const(2),
    )
}

#[test]
fn test_wallet_creation_random() {
    let wallet = Wallet::new_random(
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Verify wallet was created with mnemonic
    assert!(wallet.has_mnemonic());
    assert!(!wallet.is_watch_only());
    assert!(wallet.can_sign());

    // Verify default accounts were created (BIP44, CoinJoin, and special purpose)
    assert!(wallet.accounts.count() >= 2);

    // Verify wallet ID is set
    assert_ne!(wallet.wallet_id, [0u8; 32]);
}

#[test]
fn test_wallet_creation_from_mnemonic() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();

    let wallet = Wallet::from_mnemonic(
        mnemonic.clone(),
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Verify wallet properties
    assert!(wallet.has_mnemonic());
    assert!(!wallet.is_watch_only());
    assert!(wallet.can_sign());

    // Verify we can recover the mnemonic
    match &wallet.wallet_type {
        WalletType::Mnemonic {
            mnemonic: wallet_mnemonic,
            ..
        } => {
            assert_eq!(wallet_mnemonic.to_string(), mnemonic.to_string());
        }
        _ => panic!("Expected mnemonic wallet type"),
    }

    // `wallet_seed_bytes` returns the BIP39 seed (empty passphrase)
    let seed = wallet.wallet_seed_bytes().expect("mnemonic wallet has a seed");
    assert_eq!(seed, mnemonic.to_seed(""));

    let post_quantum_key =
        wallet.derive_post_quantum_private_key(&post_quantum_identity_key_path()).unwrap();
    assert_eq!(
        post_quantum_key.to_lower_hex_string(),
        "9a5ef8e21b054ca33bca80ef8e32294cf799daf5a4455eb477f42456ccc73459"
    );
    let p384_key = wallet.derive_p384_extended_private_key(&p384_identity_key_path()).unwrap();
    assert_eq!(
        p384_key.secret_key().to_bytes().to_lower_hex_string(),
        "7af6fe78e83ee778e6c059684480001bd0024e90e2eb567badab1abce4ff365ad75e66f7974eccb33b353fa2205dd595"
    );
}

#[test]
fn test_wallet_creation_from_seed() {
    let seed = Seed::new([0x42; 64]);

    let wallet = Wallet::from_seed(
        seed.clone(),
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Verify wallet properties
    assert!(wallet.has_seed());
    assert!(!wallet.has_mnemonic());
    assert!(!wallet.is_watch_only());
    assert!(wallet.can_sign());

    // Verify seed is stored
    match &wallet.wallet_type {
        WalletType::Seed {
            seed: wallet_seed,
            ..
        } => {
            assert_eq!(wallet_seed.as_bytes(), seed.as_bytes());
        }
        _ => panic!("Expected seed wallet type"),
    }

    // `wallet_seed_bytes` returns the stored seed bytes
    let zeroizing_seed = wallet.wallet_seed_bytes().expect("seed wallet has a seed");
    assert_eq!(*zeroizing_seed, *seed.as_bytes());
}

#[test]
fn test_wallet_creation_from_extended_key() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let root_key = RootExtendedPrivKey::new_master(&seed[..]).unwrap();
    let master_key = root_key.to_extended_priv_key(Network::Testnet);
    let master_private_key = master_key.private_key.clone();

    let wallet = Wallet::from_extended_key(
        master_key,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Verify wallet properties
    assert!(!wallet.has_mnemonic());
    assert!(!wallet.has_seed());
    assert!(!wallet.is_watch_only());
    assert!(wallet.can_sign());

    // Verify extended key is stored
    match &wallet.wallet_type {
        WalletType::ExtendedPrivKey(wallet_key) => {
            assert_eq!(wallet_key.root_private_key, master_private_key);
        }
        _ => panic!("Expected extended private key wallet type"),
    }

    // The post-quantum and P-384 trees start from the BIP39 seed, which this wallet does not keep
    assert!(matches!(
        wallet.derive_post_quantum_private_key(&post_quantum_identity_key_path()),
        Err(Error::InvalidParameter(_))
    ));
    assert!(matches!(
        wallet.derive_p384_extended_private_key(&p384_identity_key_path()),
        Err(Error::InvalidParameter(_))
    ));
}

#[test]
fn test_wallet_creation_watch_only() {
    // First create a normal wallet to get the public key
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let root_priv_key = RootExtendedPrivKey::new_master(&seed[..]).unwrap();
    let root_pub_key = root_priv_key.to_root_extended_pub_key();
    let master_xpub = root_pub_key.to_extended_pub_key(Network::Testnet);

    let wallet = Wallet::from_xpub(master_xpub, AccountCollection::new(), false).unwrap();

    // Verify wallet properties
    assert!(wallet.is_watch_only());
    assert!(!wallet.can_sign());
    assert!(!wallet.has_mnemonic());
    assert!(!wallet.is_external_signable());

    // The unit variant carries no key material on the WalletType side
    assert!(matches!(wallet.wallet_type, WalletType::WatchOnly));
    assert!(wallet.is_watch_only());
    assert!(wallet.root_extended_pub_key().is_err());
    assert!(wallet.wallet_seed_bytes().is_none());
    assert!(matches!(
        wallet.derive_post_quantum_private_key(&post_quantum_identity_key_path()),
        Err(Error::InvalidParameter(_))
    ));
    assert!(matches!(
        wallet.derive_p384_extended_private_key(&p384_identity_key_path()),
        Err(Error::InvalidParameter(_))
    ));

    // But the wallet id must still equal the hash of the source root xpub
    // (`from_xpub` derives the id from the xpub at construction time).
    let expected_id =
        Wallet::compute_wallet_id_from_root_extended_pub_key(&root_pub_key, Some(Network::Testnet));
    assert_eq!(wallet.wallet_id, expected_id);
    assert_eq!(wallet.compute_wallet_id(), expected_id);
}

#[test]
fn test_wallet_id_computation() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let root_priv_key = RootExtendedPrivKey::new_master(&seed[..]).unwrap();
    let root_pub_key = root_priv_key.to_root_extended_pub_key();

    let wallet_id =
        Wallet::compute_wallet_id_from_root_extended_pub_key(&root_pub_key, Some(Network::Testnet));

    // Wallet ID should be deterministic
    let wallet_id_2 =
        Wallet::compute_wallet_id_from_root_extended_pub_key(&root_pub_key, Some(Network::Testnet));
    assert_eq!(wallet_id, wallet_id_2);

    // Create wallet and verify ID matches

    let wallet = Wallet::from_mnemonic(
        mnemonic,
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();
    assert_eq!(wallet.wallet_id, wallet_id);
}

#[test]
fn test_wallet_recovery_same_mnemonic() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();

    // Create two wallets from the same mnemonic
    let wallet1 = Wallet::from_mnemonic(
        mnemonic.clone(),
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();
    let wallet2 = Wallet::from_mnemonic(
        mnemonic,
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Both wallets should have the same ID
    assert_eq!(wallet1.wallet_id, wallet2.wallet_id);

    // Both should generate the same addresses
    let account1 = wallet1.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).unwrap();
    let account2 = wallet2.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).unwrap();

    assert_eq!(account1.extended_public_key(), account2.extended_public_key());
}

#[test]
fn test_wallet_account_addition() {
    let mut wallet = Wallet::new_random(
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::None,
    )
    .unwrap();

    // Add account 0 first
    wallet
        .add_account(
            AccountType::Standard {
                index: ChildIndex::ZERO,
                standard_account_type: StandardAccountType::BIP44Account,
            },
            None,
        )
        .unwrap();

    // Add multiple accounts
    for i in 1..5 {
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::new_const(i),
                    standard_account_type: StandardAccountType::BIP44Account,
                },
                None,
            )
            .unwrap();
    }

    // Verify all accounts were added
    assert_eq!(wallet.accounts.standard_bip44_accounts.len(), 5); // 0-4
}

#[test]
fn test_wallet_duplicate_account_error() {
    let mut wallet = Wallet::new_random(
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::None,
    )
    .unwrap();

    // Add account 0 first
    wallet
        .add_account(
            AccountType::Standard {
                index: ChildIndex::ZERO,
                standard_account_type: StandardAccountType::BIP44Account,
            },
            None,
        )
        .unwrap();

    // Try to add the same account twice
    let result = wallet.add_account(
        AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type: StandardAccountType::BIP44Account,
        },
        None,
    );

    assert!(result.is_err());
}

#[test]
fn test_wallet_to_watch_only() {
    let wallet = Wallet::new_random(
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Convert to watch-only
    let watch_only = wallet.to_watch_only();

    assert!(watch_only.is_watch_only());
    assert!(!watch_only.can_sign());

    // Wallet ID should remain the same
    assert_eq!(wallet.wallet_id, watch_only.wallet_id);
}

#[test]
fn test_wallet_special_accounts() {
    let mut wallet = Wallet::new_random(
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Default already creates special accounts, just add identity top-up for registration 0
    wallet
        .add_account(
            AccountType::IdentityTopUp {
                registration_index: ChildIndex::ZERO,
            },
            None,
        )
        .unwrap();

    assert!(wallet.accounts.identity_registration.is_some());
    assert!(wallet.accounts.identity_topup.contains_key(&ChildIndex::ZERO));
    assert!(wallet.accounts.provider_voting_keys.is_some());
}

#[test]
fn test_wallet_deterministic_key_derivation() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();

    let wallet = Wallet::from_mnemonic(
        mnemonic,
        Network::Testnet,
        crate::wallet::initialization::WalletAccountCreationOptions::Default,
    )
    .unwrap();

    // Add same account multiple times to different wallets
    for _ in 0..3 {
        let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();

        let mut test_wallet = Wallet::from_mnemonic(
            mnemonic,
            Network::Testnet,
            crate::wallet::initialization::WalletAccountCreationOptions::Default,
        )
        .unwrap();

        test_wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::new_const(1),
                    standard_account_type: StandardAccountType::BIP44Account,
                },
                None,
            )
            .unwrap();

        // Verify keys match
        let account1 = wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).unwrap();
        let account2 = test_wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).unwrap();

        assert_eq!(account1.extended_public_key(), account2.extended_public_key());
    }
}

#[test]
fn test_wallet_external_signable() {
    let mnemonic = Mnemonic::from_phrase(TEST_MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let root_priv_key = RootExtendedPrivKey::new_master(&seed[..]).unwrap();
    let root_pub_key = root_priv_key.to_root_extended_pub_key();

    // Convert root public key to extended public key for the network
    let xpub = root_pub_key.to_extended_pub_key(Network::Testnet);
    let wallet = Wallet::from_external_signable(
        xpub,
        AccountCollection::new(), // Empty accounts for external signable wallet
    )
    .unwrap();

    assert!(wallet.is_external_signable());
    assert!(wallet.can_sign()); // Can sign with external signer
    assert!(!wallet.is_watch_only()); // Not purely watch-only

    // Unit variant carries no root key material; the wallet id is the hash
    // of the root xpub fed into `from_external_signable`.
    assert!(matches!(wallet.wallet_type, WalletType::ExternalSignable));
    assert!(wallet.root_extended_pub_key().is_err());
    let expected_id =
        Wallet::compute_wallet_id_from_root_extended_pub_key(&root_pub_key, Some(Network::Testnet));
    assert_eq!(wallet.wallet_id, expected_id);
    assert_eq!(wallet.compute_wallet_id(), expected_id);
}
