//! What `Wallet::restore` refuses, and how it tells the older layouts apart. The tests that also
//! need builds without `bls` and `eddsa` are in `key-wallet-manager/tests/wallet_backup_layouts.rs`.

use bincode::config::standard;
use bincode::Encode;
use key_wallet::account::account_collection::DashpayAccountKey;
use key_wallet::account::{Account, AccountCollection, AccountType};
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::{ChildIndex, Mnemonic, Network, Seed, Wallet};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// Magic, version, flags and length.
const HEADER_LEN: usize = 10;
const RESERVED_LEN: usize = 12;

fn index(index: u32) -> ChildIndex {
    ChildIndex::new(index).unwrap()
}

fn receiving(id: u8) -> AccountType {
    AccountType::DashpayReceivingFunds {
        index: index(0),
        user_identity_id: [id; 32],
        friend_identity_id: [id + 1; 32],
    }
}

fn mnemonic_wallet() -> Wallet {
    Wallet::from_mnemonic(
        Mnemonic::from_phrase(PHRASE).unwrap(),
        Network::Testnet,
        WalletAccountCreationOptions::Default,
    )
    .unwrap()
}

fn seed_wallet(seed: u8) -> Wallet {
    Wallet::from_seed(
        Seed::new([seed; 64]),
        Network::Testnet,
        WalletAccountCreationOptions::Default,
    )
    .unwrap()
}

fn encoded(value: &impl Encode) -> Vec<u8> {
    bincode::encode_to_vec(value, standard()).unwrap()
}

/// The backup that an older version made in a build with these features.
fn older_backup(wallet: &Wallet, bls: bool, eddsa: bool) -> Vec<u8> {
    let accounts = &wallet.accounts;
    let mut without = wallet.clone();
    without.accounts.provider_operator_keys = None;
    without.accounts.provider_platform_keys = None;
    without.accounts.dashpay_receival_accounts.clear();
    without.accounts.dashpay_external_accounts.clear();
    without.accounts.platform_payment_accounts.clear();
    let mut bytes = encoded(&without);
    bytes.truncate(bytes.len() - 5);
    if bls {
        bytes.extend(encoded(&accounts.provider_operator_keys));
    }
    if eddsa {
        bytes.extend(encoded(&accounts.provider_platform_keys));
    }
    bytes.extend(encoded(&accounts.dashpay_receival_accounts));
    bytes.extend(encoded(&accounts.dashpay_external_accounts));
    bytes.extend(encoded(&accounts.platform_payment_accounts));
    bytes
}

fn framed(wallet: &[u8]) -> Vec<u8> {
    let mut bytes = b"\xffKWW\x01\0".to_vec();
    bytes.extend((wallet.len() as u32).to_le_bytes());
    bytes.extend(wallet);
    bytes.extend([0; RESERVED_LEN]);
    bytes
}

fn refusal(bytes: &[u8]) -> String {
    Wallet::restore(bytes).unwrap_err().to_string()
}

fn assert_no_backup(wallet: &Wallet, reason: &str) {
    let error = wallet.backup().unwrap_err().to_string();
    assert!(error.contains("Failed to backup wallet") && error.contains(reason), "{error}");
    assert!(refusal(&framed(&encoded(wallet))).contains(reason));
}

#[test]
fn a_backup_is_the_encoded_wallet_in_a_versioned_frame() {
    let wallet = mnemonic_wallet();
    let root = wallet.derive_extended_private_key(&"m".parse().unwrap()).unwrap();
    let from_root = Wallet::from_extended_key(root, WalletAccountCreationOptions::Default);
    let external =
        Wallet::new_external_signable(Network::Testnet, wallet.wallet_id, wallet.accounts.clone());
    let wallets = [wallet.to_watch_only(), wallet, seed_wallet(7), from_root.unwrap(), external];
    for wallet in wallets {
        let backup = wallet.backup().unwrap();
        let inner = encoded(&wallet);
        assert_eq!(backup, framed(&inner));
        assert_eq!(backup.capacity(), backup.len(), "growing leaves copies of the secrets");
        assert_eq!(encoded(&Wallet::restore(&backup).unwrap()), inner);
        assert_eq!(encoded(&Wallet::restore(&inner).unwrap()), inner);
    }
}

/// The account of this contact can also be read as an Ed25519 account: its IDs hold the length of a
/// wallet ID, a type, two networks and a child number.
#[test]
fn an_older_backup_is_not_read_in_a_wrong_layout() {
    let mut wallet = mnemonic_wallet();
    wallet.accounts.provider_operator_keys = None;
    wallet.accounts.provider_platform_keys = None;
    let platform_type = encoded(&AccountType::ProviderPlatformKeys)[0];
    let mut read = 0;
    for nonce in 0..=u16::MAX {
        let mut user_identity_id = [0; 32];
        user_identity_id[0] = 192;
        user_identity_id[1..3].copy_from_slice(&nonce.to_le_bytes());
        let mut friend_identity_id = [0; 32];
        friend_identity_id[22..25].copy_from_slice(&[platform_type, 1, 1]);
        let account = AccountType::DashpayReceivingFunds {
            index: index(1),
            user_identity_id,
            friend_identity_id,
        };
        let path = account.derivation_path(Network::Testnet);
        let key = wallet.derive_extended_public_key(&path).unwrap();
        if key.chain_code[31] > 1 {
            continue;
        }
        let mut wallet = wallet.clone();
        wallet.add_account(account, None).unwrap();
        let restored = Wallet::restore(&older_backup(&wallet, false, false)).unwrap();
        assert_eq!(encoded(&restored), encoded(&wallet));
        read += 1;
        // Every second key is also a valid Ed25519 key.
        if read == 8 {
            return;
        }
    }
    panic!("{read} keys");
}

#[test]
fn a_claimed_length_above_the_limit_is_refused() {
    let backup = mnemonic_wallet().backup().unwrap();
    // The length of the phrase, after the network, the wallet ID and the wallet type.
    let phrase_len = HEADER_LEN + 34;
    assert_eq!(backup[phrase_len], PHRASE.len() as u8);
    let mut wallet = backup[HEADER_LEN..phrase_len].to_vec();
    wallet.push(0xfd);
    wallet.extend((1u64 << 62).to_le_bytes());
    refusal(&wallet);
    refusal(&framed(&wallet));

    let mut without_accounts = mnemonic_wallet();
    without_accounts.accounts = AccountCollection::new();
    let bytes = encoded(&without_accounts);
    let accounts = bytes.len() - encoded(&without_accounts.accounts).len();
    for claimed in [1u64 << 30, 1 << 62] {
        let mut wallet = bytes[..accounts].to_vec();
        wallet.push(0xfd);
        wallet.extend(claimed.to_le_bytes());
        assert!(refusal(&framed(&wallet)).contains("LimitExceeded"));
    }
}

#[test]
fn an_account_under_another_type_is_refused_only_where_the_layouts_differ() {
    let layouts = [(true, true), (true, false), (false, true), (false, false)];
    let mut wallet = mnemonic_wallet();
    let account = wallet.accounts.standard_bip44_accounts[&index(0)].clone();
    wallet.accounts.provider_operator_keys = None;
    wallet.accounts.provider_platform_keys = None;
    wallet.accounts.identity_invitation = Some(account.clone());
    for (bls, eddsa) in layouts {
        let restored = Wallet::restore(&older_backup(&wallet, bls, eddsa)).unwrap();
        assert_eq!(encoded(&restored), encoded(&wallet));
    }
    assert_eq!(encoded(&Wallet::restore(&wallet.backup().unwrap()).unwrap()), encoded(&wallet));

    let mut other_class = wallet.clone();
    let payment = other_class.accounts.platform_payment_accounts.values_mut().next().unwrap();
    payment.account_type = AccountType::PlatformPayment {
        account: index(0),
        key_class: index(1),
    };
    for (bls, eddsa) in layouts {
        assert!(refusal(&older_backup(&other_class, bls, eddsa)).contains("under its own type"));
    }
    assert_no_backup(&other_class, "under its own type");

    wallet.add_account(receiving(1), None).unwrap();
    *wallet.accounts.dashpay_receival_accounts.values_mut().next().unwrap() = account;
    for (bls, eddsa) in layouts {
        assert!(refusal(&older_backup(&wallet, bls, eddsa)).contains("under its own type"));
    }
    assert_no_backup(&wallet, "under its own type");
}

#[test]
fn a_wallet_too_large_to_restore_gets_no_backup() {
    let mut wallet = mnemonic_wallet().to_watch_only();
    let account = wallet.accounts.standard_bip44_accounts[&index(0)].clone();
    let too_many = (64 << 20) / size_of::<(DashpayAccountKey, Account)>() + 1;
    for number in 0..too_many {
        let mut user_identity_id = [0; 32];
        user_identity_id[..size_of::<usize>()].copy_from_slice(&number.to_be_bytes());
        let account_type = AccountType::DashpayReceivingFunds {
            index: index(0),
            user_identity_id,
            friend_identity_id: [0; 32],
        };
        let account = Account {
            account_type,
            ..account.clone()
        };
        wallet.accounts.insert(account).unwrap();
    }
    assert_no_backup(&wallet, "LimitExceeded");
}
