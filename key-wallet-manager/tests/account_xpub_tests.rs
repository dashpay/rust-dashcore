//! `WalletManager::import_wallet_from_account_xpub`.

use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::{Address, ChildIndex, Mnemonic, Network, Wallet};
use key_wallet_manager::{WalletError, WalletId, WalletManager};
use test_case::test_case;

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// The keys of `PHRASE`, derived with an independent BIP32 implementation.
const TPUB_MASTER: &str = "tpubD6NzVbkrYhZ4XYa9MoLt4BiMZ4gkt2faZ4BcmKu2a9te4LDpQmvEz2L2yDERivHxFPnxXXhqDRkUNnQCpZggCyEZLBktV7VaSmwayqMJy1s";
const TPUB_ACCOUNT_0: &str = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
const TPUB_ACCOUNT_1: &str = "tpubDC5FSnBiZDMmkoat4aZFfbJdEthnPqJ1jXZcKWJNKC4yJanLA55dRW5qKJRRvAo1SwaXeUx2ayUQyVJ6eCbABbBB8Wn3T7dAuVJRnZgntVC";
const XPUB_ACCOUNT_0: &str = "xpub6CYEjsU6zPM3sADS2ubu2aZeGxCm3C5KabkCpo4rkNbXGAH9M7rRUJ4E5CKiyUddmRzrSCopPzisTBrXkfCD4o577XKM9mzyZtP1Xdbizyk";

type Manager = WalletManager<ManagedWalletInfo>;

fn address(manager: &mut Manager, wallet: &WalletId, account: ChildIndex) -> Address {
    manager.next_receive_address(wallet, account, AccountTypePreference::BIP44, false).unwrap()
}

#[test_case(Network::Mainnet, XPUB_ACCOUNT_0, 0)]
#[test_case(Network::Testnet, TPUB_ACCOUNT_0, 0)]
#[test_case(Network::Testnet, TPUB_ACCOUNT_1, 1)]
#[test_case(Network::Devnet, TPUB_ACCOUNT_0, 0)]
#[test_case(Network::Regtest, TPUB_ACCOUNT_1, 1)]
fn the_account_gives_the_addresses_of_the_whole_wallet(network: Network, xpub: &str, index: u32) {
    let index = ChildIndex::new(index).unwrap();
    let options = WalletAccountCreationOptions::BIP44AccountsOnly([index].into());
    let mut full = Manager::new(network);
    let full_id = full.create_wallet_from_mnemonic(PHRASE, 0, options).unwrap();

    let mut watch = Manager::new(network);
    let id = watch.import_wallet_from_account_xpub(xpub, 0, false).unwrap();
    assert_eq!(address(&mut watch, &id, index), address(&mut full, &full_id, index));

    let wallet = watch.get_wallet(&id).unwrap();
    assert!(wallet.is_watch_only());
    assert_eq!(wallet.network, network);
    let accounts = wallet.accounts.all_accounts();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].parent_wallet_id, Some(id));
    assert!(matches!(
        watch.import_wallet_from_account_xpub(xpub, 0, true),
        Err(WalletError::WalletExists(existing)) if existing == id
    ));
}

#[test]
fn the_wallet_can_be_external_signable() {
    let mut manager = Manager::new(Network::Testnet);
    let id = manager.import_wallet_from_account_xpub(TPUB_ACCOUNT_0, 0, true).unwrap();
    let wallet = manager.get_wallet(&id).unwrap();
    assert!(wallet.is_external_signable() && !wallet.is_watch_only());
}

#[test_case(Network::Mainnet, TPUB_ACCOUNT_0)]
#[test_case(Network::Testnet, XPUB_ACCOUNT_0)]
fn a_key_for_another_network_is_refused(network: Network, xpub: &str) {
    let error = Manager::new(network).import_wallet_from_account_xpub(xpub, 0, false).unwrap_err();
    assert!(matches!(error, WalletError::InvalidNetwork), "{error}");
}

#[test_case(TPUB_MASTER, "not that of a BIP44 account")]
#[test_case("tpub", "Invalid extended key")]
fn other_keys_are_refused(xpub: &str, reason: &str) {
    let mut manager = Manager::new(Network::Testnet);
    let error = manager.import_wallet_from_account_xpub(xpub, 0, false).unwrap_err();
    assert!(matches!(&error, WalletError::InvalidParameter(e) if e.contains(reason)), "{error}");
}

#[test]
fn a_key_of_another_level_is_refused() {
    let wallet = Wallet::from_mnemonic(
        Mnemonic::from_phrase(PHRASE).unwrap(),
        Network::Testnet,
        WalletAccountCreationOptions::None,
    )
    .unwrap();
    for path in ["m/44'/1'", "m/44'/1'/0", "m/44'/1'/0'/0", "m/44'/1'/0'/0'"] {
        let key = wallet.derive_extended_public_key(&path.parse().unwrap()).unwrap();
        let mut manager = Manager::new(Network::Testnet);
        let error =
            manager.import_wallet_from_account_xpub(&key.to_string(), 0, false).unwrap_err();
        assert!(
            matches!(&error, WalletError::InvalidParameter(e) if e.contains("not that of a BIP44 account")),
            "{path}: {error}"
        );
    }
}
