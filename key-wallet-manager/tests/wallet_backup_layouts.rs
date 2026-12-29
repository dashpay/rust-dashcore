//! The backups of older builds, whose layout depended on `bls` and `eddsa`, and the one layout that
//! every build writes now. These tests need builds of `key-wallet` without the two features, and its
//! own tests always have both.

use std::collections::BTreeSet;

use key_wallet::wallet::initialization::{
    PlatformPaymentAccountSpec, WalletAccountCreationOptions,
};
use key_wallet::{
    Account, AccountCollection, AccountType, ChildIndex, Error, ExtendedPubKey, Language, Mnemonic,
    Network, Wallet,
};
use test_case::test_case;

const BLS_AND_EDDSA: &[u8] = include_bytes!("data/wallet_backup/bls_and_eddsa.bin");
const BLS: &[u8] = include_bytes!("data/wallet_backup/bls.bin");
const EDDSA: &[u8] = include_bytes!("data/wallet_backup/eddsa.bin");
const NEITHER: &[u8] = include_bytes!("data/wallet_backup/neither.bin");
const VERSION_1: &[u8] = include_bytes!("data/wallet_backup/version_1.bin");

const DASHPAY_RECEIVING: AccountType = AccountType::DashpayReceivingFunds {
    index: ChildIndex::ZERO,
    user_identity_id: [1; 32],
    friend_identity_id: [2; 32],
};
const DASHPAY_RECEIVING_2: AccountType = AccountType::DashpayReceivingFunds {
    index: ChildIndex::ZERO,
    user_identity_id: [1; 32],
    friend_identity_id: [3; 32],
};
const DASHPAY_EXTERNAL: AccountType = AccountType::DashpayExternalAccount {
    index: ChildIndex::ZERO,
    user_identity_id: [1; 32],
    friend_identity_id: [2; 32],
};

/// Returns the wallet of the stored backups, with the accounts this build can have.
fn wallet() -> Wallet {
    wallet_with(&[DASHPAY_RECEIVING, DASHPAY_EXTERNAL])
}

fn wallet_with(dashpay: &[AccountType]) -> Wallet {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let zero = BTreeSet::from([ChildIndex::ZERO]);
    let mut wallet = Wallet::from_mnemonic(
        Mnemonic::from_phrase_in(phrase, Language::English).unwrap(),
        Network::Testnet,
        WalletAccountCreationOptions::AllAccounts(
            zero.clone(),
            zero.clone(),
            zero.clone(),
            zero,
            BTreeSet::from([PlatformPaymentAccountSpec::default()]),
        ),
    )
    .unwrap();
    for account_type in dashpay {
        wallet.add_account(*account_type, None).unwrap();
    }
    wallet
}

fn account_keys(wallet: &Wallet) -> Vec<(AccountType, ExtendedPubKey)> {
    let accounts = wallet.accounts.all_accounts();
    accounts.into_iter().map(|account| (account.account_type, account.account_xpub)).collect()
}

const NOT_IN_THIS_BUILD: &str = "this build does not have the keys of an account";

fn assert_refused(backup: &[u8], reason: &str) {
    let error = Wallet::restore(backup).unwrap_err();
    assert!(matches!(&error, Error::Serialization(e) if e.contains(reason)), "{error}");
}

fn has(wallet: &Wallet, account_type: AccountType) -> bool {
    wallet.accounts.contains_account_type(&account_type)
}

/// Returns where [`NEITHER`] has its first DashPay account, and the other layouts have the BLS and
/// the Ed25519 account.
fn places_at() -> usize {
    let dashpay_receiving = [&[1, 0][..], &[1; 32]].concat();
    NEITHER.windows(34).position(|window| window == dashpay_receiving).unwrap()
}

/// Returns [`NEITHER`] with `places` empty places for the BLS and the Ed25519 account.
fn with_empty_places(places: usize) -> Vec<u8> {
    let at = places_at();
    [&NEITHER[..at], &vec![0; places], &NEITHER[at..]].concat()
}

/// Returns the wallet in the backup of `wallet`.
fn contents(wallet: &Wallet) -> Vec<u8> {
    let backup = wallet.backup().unwrap();
    backup[10..backup.len() - 12].to_vec()
}

/// Returns the maps after the two places in the backup of `wallet`.
fn after_places(wallet: &Wallet) -> Vec<u8> {
    let taken = |account_type, stored: &[u8]| match has(wallet, account_type) {
        true => stored.len() - NEITHER.len(),
        false => 1,
    };
    let places = taken(AccountType::ProviderOperatorKeys, BLS)
        + taken(AccountType::ProviderPlatformKeys, EDDSA);
    contents(wallet)[places_at() + places..].to_vec()
}

fn version_1(wallet: &[u8]) -> Vec<u8> {
    let length = u32::try_from(wallet.len()).unwrap().to_le_bytes();
    [&b"\xFFKWW\x01\x00"[..], &length, wallet, &[0; 12]].concat()
}

#[test_case(BLS_AND_EDDSA, true, true ; "bls and eddsa")]
#[test_case(BLS, true, false ; "bls")]
#[test_case(EDDSA, false, true ; "eddsa")]
#[test_case(NEITHER, false, false ; "neither")]
#[test_case(VERSION_1, true, true ; "version 1")]
fn restores_a_stored_backup(backup: &[u8], bls: bool, eddsa: bool) {
    let created = wallet();
    if (bls && !has(&created, AccountType::ProviderOperatorKeys))
        || (eddsa && !has(&created, AccountType::ProviderPlatformKeys))
    {
        return assert_refused(backup, NOT_IN_THIS_BUILD);
    }

    let restored = Wallet::restore(backup).unwrap();
    assert_eq!(restored.wallet_id, created.wallet_id);
    assert_eq!(account_keys(&restored), account_keys(&created));
    assert_eq!(has(&restored, AccountType::ProviderOperatorKeys), bls);
    assert_eq!(has(&restored, AccountType::ProviderPlatformKeys), eddsa);
    if bls && eddsa {
        assert_eq!(restored.backup().unwrap(), VERSION_1);
    }
}

#[test_case(0)]
#[test_case(1)]
#[test_case(2)]
fn backup_is_the_same_in_every_build(empty_places: usize) {
    let restored = Wallet::restore(&with_empty_places(empty_places)).unwrap();
    let backup = restored.backup().unwrap();
    assert_eq!(backup, version_1(&with_empty_places(2)));
    assert_eq!(Wallet::restore(&backup).unwrap().backup().unwrap(), backup);
}

/// Every older layout, with and without its accounts, around DashPay accounts that can look like
/// an empty or a taken place.
#[test_case(&[] ; "none")]
#[test_case(&[DASHPAY_RECEIVING] ; "one receiving")]
#[test_case(&[DASHPAY_RECEIVING, DASHPAY_RECEIVING_2] ; "two receiving")]
#[test_case(&[DASHPAY_EXTERNAL] ; "one external")]
#[test_case(&[DASHPAY_RECEIVING, DASHPAY_EXTERNAL] ; "one each")]
fn restores_every_older_layout(dashpay: &[AccountType]) {
    let at = places_at();
    let place = |stored: &'static [u8]| &stored[at..at + stored.len() - NEITHER.len()];
    let (bls, eddsa) = (place(BLS), place(EDDSA));
    let empty = &[0][..];

    let created = wallet_with(dashpay);
    let has_bls = has(&created, AccountType::ProviderOperatorKeys);
    let has_eddsa = has(&created, AccountType::ProviderPlatformKeys);
    let all = contents(&created);
    let after = &after_places(&created)[..];

    for places in [
        &[][..],
        &[empty],
        &[bls],
        &[eddsa],
        &[empty, empty],
        &[bls, empty],
        &[empty, eddsa],
        &[bls, eddsa],
    ] {
        let backup = [&all[..at], &places.concat(), after].concat();
        let (needs_bls, needs_eddsa) = (places.contains(&bls), places.contains(&eddsa));
        if (needs_bls && !has_bls) || (needs_eddsa && !has_eddsa) {
            assert_refused(&backup, &format!("{NOT_IN_THIS_BUILD}, or the wallet is damaged"));
            continue;
        }
        let restored = Wallet::restore(&backup).unwrap();
        let bls = if needs_bls {
            bls
        } else {
            empty
        };
        let eddsa = if needs_eddsa {
            eddsa
        } else {
            empty
        };
        assert_eq!(contents(&restored), [&all[..at], bls, eddsa, after].concat());
    }
}

/// Returns a testnet wallet with a standard account and `dashpay`, all of them on `network`.
fn watch_only(dashpay: &[AccountType], network: Network) -> Wallet {
    let (standard, xpub) = account_keys(&wallet())[0];
    let mut accounts = AccountCollection::default();
    for account_type in [standard].iter().chain(dashpay) {
        let account = Account::from_xpub(None, *account_type, xpub, network).unwrap();
        accounts.insert(account).unwrap();
    }
    Wallet::new_watch_only(Network::Testnet, [7; 32], accounts)
}

/// Returns the bytes of `wallet`, a watch-only one whose first DashPay account is
/// [`DASHPAY_RECEIVING`] if it has any, with none, one and two empty places for the BLS and the
/// Ed25519 account.
fn older_layouts(wallet: &Wallet) -> [Vec<u8>; 3] {
    let all = contents(wallet);
    // The places are the last two zero bytes before the DashPay accounts.
    let receiving = [&[1, 0][..], &[1; 32]].concat();
    let dashpay = all.windows(34).position(|window| window == receiving);
    let after = dashpay.unwrap_or(all.len() - 3);
    [0, 1, 2].map(|places| [&all[..after - 2], &vec![0; places], &all[after..]].concat())
}

/// The accounts of a `tpub` wallet can name another network than the wallet does.
#[test_case(&[] ; "no dashpay account")]
#[test_case(&[DASHPAY_RECEIVING] ; "one receiving")]
fn restores_accounts_of_another_network(dashpay: &[AccountType]) {
    let created = watch_only(dashpay, Network::Regtest);
    for backup in older_layouts(&created) {
        let restored = Wallet::restore(&backup).unwrap();
        assert_eq!(account_keys(&restored), account_keys(&created));
        assert_eq!(contents(&restored), contents(&created));
    }
}

/// An older layout does not say which one it is, so its accounts have to be under their own types.
#[test]
fn refuses_an_account_under_another_index() {
    let mut created = watch_only(&[DASHPAY_RECEIVING], Network::Testnet);
    let standard = &mut created.accounts.standard_bip44_accounts;
    let account = standard.pop_first().unwrap().1;
    standard.insert(ChildIndex::new(1).unwrap(), account);
    for backup in older_layouts(&created) {
        assert_refused(&backup, "");
    }
    assert_eq!(
        contents(&Wallet::restore(&version_1(&contents(&created))).unwrap()),
        contents(&created)
    );
}

/// Without its last empty map, a backup with places fits a layout with one place less, where the
/// account that receives is in the place of one that sends. Without any DashPay account the rest
/// is what a build with one feature writes for the same wallet.
#[test]
fn refuses_a_cut_backup_with_an_account_out_of_place() {
    for backup in older_layouts(&watch_only(&[DASHPAY_RECEIVING], Network::Testnet)) {
        assert_refused(&backup[..backup.len() - 1], "");
        assert_refused(&backup[..backup.len() - 2], "");
    }

    let created = watch_only(&[], Network::Testnet);
    let backup = contents(&created);
    let restored = Wallet::restore(&backup[..backup.len() - 1]).unwrap();
    assert_eq!(restored.backup().unwrap(), created.backup().unwrap());
}

/// The empty places and maps before the last accounts are what a build with one feature writes for a
/// wallet without any of them. Only the versioned file, which has a length, tells that it was cut.
#[test]
fn a_cut_older_backup_can_read_without_its_last_accounts() {
    let payment = |wallet: &Wallet| wallet.accounts.platform_payment_accounts.len();
    let created = wallet_with(&[]);
    let at = places_at();
    let backup = [&NEITHER[..at], &[0, 0], &after_places(&created)].concat();
    assert_eq!(payment(&Wallet::restore(&backup).unwrap()), 1);
    let cut = at + 4;
    assert_eq!(payment(&Wallet::restore(&backup[..cut]).unwrap()), 0);
    assert_refused(&version_1(&backup)[..10 + cut], "truncated");
}

#[test]
fn refuses_bytes_it_does_not_know() {
    for places in 0..=2 {
        let backup = with_empty_places(places);
        assert_refused(&[&backup[..], &[0]].concat(), "");
        assert_refused(&backup[..backup.len() - 1], "");
    }

    let backup = version_1(&with_empty_places(2));
    assert_refused(&[&backup[..], &[0]].concat(), "trailing bytes");
    assert_refused(&version_1(&[&with_empty_places(2)[..], &[0]].concat()), "trailing bytes");
    for length in 4..10 {
        assert_refused(&backup[..length], "truncated");
    }
    for (at, change, reason) in [
        (4, 1, "version"),
        (5, 2, "flags"),
        (6, 1, "trailing bytes"),
        (backup.len() - 12, 1, ""),
        (backup.len() - 1, 1, ""),
    ] {
        let mut changed = backup.clone();
        changed[at] += change;
        assert_refused(&changed, reason);
    }
}
