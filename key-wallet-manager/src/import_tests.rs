use super::test_helpers::TEST_MNEMONIC;
use super::*;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;

/// The keys of [`TEST_MNEMONIC`], derived with an independent BIP32 implementation.
const TPUB_ACCOUNT_0: &str = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
const TPUB_ACCOUNT_1: &str = "tpubDC5FSnBiZDMmkoat4aZFfbJdEthnPqJ1jXZcKWJNKC4yJanLA55dRW5qKJRRvAo1SwaXeUx2ayUQyVJ6eCbABbBB8Wn3T7dAuVJRnZgntVC";
const TPUB_MASTER: &str = "tpubD6NzVbkrYhZ4XYa9MoLt4BiMZ4gkt2faZ4BcmKu2a9te4LDpQmvEz2L2yDERivHxFPnxXXhqDRkUNnQCpZggCyEZLBktV7VaSmwayqMJy1s";
const XPUB_ACCOUNT_0: &str = "xpub6CYEjsU6zPM3sADS2ubu2aZeGxCm3C5KabkCpo4rkNbXGAH9M7rRUJ4E5CKiyUddmRzrSCopPzisTBrXkfCD4o577XKM9mzyZtP1Xdbizyk";
const FIRST_TESTNET_ADDRESS: &str = "yRd4FhXfVGHXpsuZXPNkMrfD9GVj46pnjt";

type Manager = WalletManager<ManagedWalletInfo>;

fn first_address(manager: &mut Manager, id: &WalletId) -> Address {
    manager.next_receive_address(id, ChildIndex::ZERO, AccountTypePreference::BIP44, false).unwrap()
}

fn refusal(network: Network, key: &str) -> String {
    match Manager::new(network).import_bip44_account_xpub(key, 0) {
        Err(WalletError::InvalidParameter(text)) => text,
        other => panic!("{other:?}"),
    }
}

#[test]
fn import_bip44_account_xpub_matches_the_mnemonic_wallet() {
    for network in [Network::Testnet, Network::Regtest] {
        let mut full = Manager::new(network);
        let options = WalletAccountCreationOptions::Default;
        let full_id = full.create_wallet_from_mnemonic(TEST_MNEMONIC, 0, options).unwrap();
        let account =
            &full.get_wallet(&full_id).unwrap().accounts.standard_bip44_accounts[&ChildIndex::ZERO];
        assert_eq!(account.account_xpub.to_string(), TPUB_ACCOUNT_0);

        let mut watch = Manager::new(network);
        let id = watch.import_bip44_account_xpub(TPUB_ACCOUNT_0, 0).unwrap();
        let address = first_address(&mut watch, &id);
        assert_eq!(address, first_address(&mut full, &full_id));
        if network == Network::Testnet {
            assert_eq!(address.to_string(), FIRST_TESTNET_ADDRESS);
        }
    }

    let text = refusal(Network::Mainnet, TPUB_ACCOUNT_0);
    assert!(text.contains("test-chain (tpub)") && text.contains("mainnet"), "{text}");
    let text = refusal(Network::Testnet, XPUB_ACCOUNT_0);
    assert!(text.contains("mainnet (xpub)") && text.contains("testnet"), "{text}");
    for key in [TPUB_MASTER, TPUB_ACCOUNT_1] {
        let text = refusal(Network::Testnet, key);
        assert!(text.contains("not an account-level BIP44 account-0 xpub"), "{text}");
    }
    assert!(refusal(Network::Testnet, "tpub").contains("Invalid xpub"));

    let mut one = Manager::new(Network::Mainnet);
    let mut two = Manager::new(Network::Mainnet);
    let id = one.import_bip44_account_xpub(XPUB_ACCOUNT_0, 7).unwrap();
    assert_eq!(two.import_bip44_account_xpub(&format!(" {XPUB_ACCOUNT_0}\r"), 0).unwrap(), id);
    assert!(matches!(
        one.import_bip44_account_xpub(XPUB_ACCOUNT_0, 7),
        Err(WalletError::WalletExists(existing)) if existing == id
    ));

    let wallet = one.get_wallet(&id).unwrap();
    assert!(wallet.is_watch_only());
    assert_eq!(wallet.accounts.all_accounts().len(), 1);
    assert!(wallet.accounts.standard_bip44_accounts.contains_key(&ChildIndex::ZERO));
}
