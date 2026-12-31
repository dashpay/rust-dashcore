//! These tests need builds of `key-wallet` without `bls` and `eddsa`. Its own tests always have
//! both features.

use std::collections::BTreeSet;

use key_wallet::wallet::initialization::{
    PlatformPaymentAccountSpec, WalletAccountCreationOptions,
};
use key_wallet::{
    Account, AccountCollection, AccountType, ChildIndex, Error, ExtendedPubKey, Language, Mnemonic,
    Network, Wallet,
};
use test_case::test_case;

// The first four are what version 0.47.0 writes in builds with the features they name.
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

/// Returns the BLS account of [`BLS`] or the Ed25519 account of [`EDDSA`], as it is stored there.
fn place(stored: &'static [u8]) -> &'static [u8] {
    let at = places_at();
    &stored[at..at + stored.len() - NEITHER.len()]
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
    let restored = Wallet::restore(backup).unwrap();
    assert_eq!(restored.wallet_id, created.wallet_id);
    assert_eq!(restored.wallet_seed_bytes(), created.wallet_seed_bytes());
    assert_eq!(account_keys(&restored), account_keys(&created));
    for (account_type, stored) in
        [(AccountType::ProviderOperatorKeys, bls), (AccountType::ProviderPlatformKeys, eddsa)]
    {
        assert_eq!(has(&restored, account_type), stored && has(&created, account_type));
    }

    let at = places_at();
    let (bls_place, eddsa_place) = (
        if bls {
            place(BLS)
        } else {
            &[0]
        },
        if eddsa {
            place(EDDSA)
        } else {
            &[0]
        },
    );
    let complete = version_1(&[&NEITHER[..at], bls_place, eddsa_place, &NEITHER[at..]].concat());
    assert_eq!(restored.clone().backup().unwrap(), complete, "an account is lost");
    if backup == VERSION_1 || backup == BLS_AND_EDDSA {
        assert_eq!(complete, VERSION_1);
    }
    if bls == has(&created, AccountType::ProviderOperatorKeys)
        && eddsa == has(&created, AccountType::ProviderPlatformKeys)
    {
        assert_eq!(complete, created.backup().unwrap(), "a key is another one");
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
    let (bls, eddsa) = (place(BLS), place(EDDSA));
    let empty = &[0][..];

    let created = wallet_with(dashpay);
    let all = contents(&created);
    let with_payment = after_places(&created);
    let mut without_payment = created.clone();
    without_payment.accounts.platform_payment_accounts.clear();
    let without_payment = after_places(&without_payment);

    let layouts = [
        &[][..],
        &[empty],
        &[bls],
        &[eddsa],
        &[empty, empty],
        &[bls, empty],
        &[empty, eddsa],
        &[bls, eddsa],
    ];
    for after in [&with_payment[..], &without_payment] {
        for places in layouts {
            let backup = [&all[..at], &places.concat(), after].concat();
            let restored = Wallet::restore(&backup).unwrap();
            let stored = |account| {
                if places.contains(&account) {
                    account
                } else {
                    empty
                }
            };
            let complete = [&all[..at], stored(bls), stored(eddsa), after].concat();
            assert_eq!(contents(&restored), complete);
            assert!(Wallet::restore(&[&backup[..], &[1]].concat()).is_err());
        }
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

/// Every layout has the standard accounts in one place, so whatever is there tells nothing.
#[test]
fn restores_a_standard_account_under_another_index() {
    let mut created = watch_only(&[DASHPAY_RECEIVING], Network::Testnet);
    let standard = &mut created.accounts.standard_bip44_accounts;
    let account = standard.pop_first().unwrap().1;
    standard.insert(ChildIndex::new(1).unwrap(), account);
    for backup in older_layouts(&created) {
        assert_eq!(contents(&Wallet::restore(&backup).unwrap()), contents(&created));
    }
}

/// Without its last empty map, a backup with places fits a layout with one place less, where the
/// account that receives is in the place of one that sends. Without any DashPay account the rest
/// is what a build with one feature writes for the same wallet.
#[test]
fn refuses_a_cut_backup_with_an_account_out_of_place() {
    let [none, one, both] = older_layouts(&watch_only(&[DASHPAY_RECEIVING], Network::Testnet));
    assert!(Wallet::restore(&none[..none.len() - 1]).is_err());
    assert_refused(&one[..one.len() - 1], "under its own type");
    assert_refused(&both[..both.len() - 1], "under its own type");
    for backup in [none, one, both] {
        assert!(Wallet::restore(&backup[..backup.len() - 2]).is_err());
    }

    let created = watch_only(&[], Network::Testnet);
    let backup = contents(&created);
    let restored = Wallet::restore(&backup[..backup.len() - 1]).unwrap();
    assert_eq!(restored.backup().unwrap(), created.backup().unwrap());
}

/// The empty places and maps before the last accounts are what a build with one feature writes for a
/// wallet without any of them. Only the versioned backup, which has a length, tells that it was cut.
#[test]
fn a_cut_older_backup_can_read_without_its_last_accounts() {
    let payment = |wallet: &Wallet| wallet.accounts.platform_payment_accounts.len();
    let created = wallet_with(&[]);
    let at = places_at();
    let backup = [&NEITHER[..at], &[0, 0], &after_places(&created)].concat();
    assert_eq!(payment(&Wallet::restore(&backup).unwrap()), 1);
    let cut = at + 4;
    assert_eq!(payment(&Wallet::restore(&backup[..cut]).unwrap()), 0);
    assert_refused(&version_1(&backup)[..10 + cut], "cut off");
}

#[test]
fn refuses_bytes_it_does_not_know() {
    for places in 0..=2 {
        let backup = with_empty_places(places);
        assert!(Wallet::restore(&[&backup[..], &[0]].concat()).is_err());
        assert!(Wallet::restore(&backup[..backup.len() - 1]).is_err());
    }

    let backup = version_1(&with_empty_places(2));
    for cut in 0..4 {
        assert!(Wallet::restore(&backup[..cut]).is_err());
    }
    for cut in 4..backup.len() {
        assert_refused(&backup[..cut], "cut off");
    }
    assert_refused(&version_1(&[&with_empty_places(2)[..], &[0]].concat()), "left over");
    for (at, reason) in [
        (4, "format 2"),
        (5, "doesn't know"),
        (9, "cut off"),
        (backup.len() - 12, "doesn't know"),
        (backup.len() - 1, "doesn't know"),
    ] {
        let mut changed = backup.clone();
        changed[at] += 1;
        assert_refused(&changed, reason);
    }
    let mut version_0 = backup.clone();
    version_0[4] = 0;
    assert_refused(&version_0, "format 0");
    assert_refused(&[&backup[..], &[0]].concat(), "doesn't know");
}

/// Builds that lack the feature of an account check what they keep.
#[test]
fn refuses_a_damaged_bls_or_ed25519_account() {
    // Where an account has its type, after the wallet ID, and the BLS key its length.
    const TYPE: usize = 35;
    const KEY_LEN: usize = 45;
    let with = |place: &[u8]| {
        let at = places_at();
        [&NEITHER[..at], place, &NEITHER[at..]].concat()
    };
    let (bls, eddsa) = (place(BLS), place(EDDSA));
    let empty = &[0][..];
    for (account, other, before, after) in
        [(bls, eddsa, &[][..], empty), (eddsa, bls, empty, &[][..])]
    {
        let both = |account: &[u8]| version_1(&with(&[before, account, after].concat()));
        assert!(Wallet::restore(&with(account)).is_ok());
        assert!(Wallet::restore(&both(account)).is_ok());
        let mut account = account.to_vec();
        account[TYPE] = other[TYPE];
        assert_refused(&with(&account), "under its own type");
        assert_refused(&both(&account), "under its own type");
    }

    assert_eq!(bls[KEY_LEN], 48);
    let mut short = bls.to_vec();
    short[KEY_LEN] -= 1;
    short.remove(KEY_LEN + 1);
    assert!(Wallet::restore(&with(&short)).is_err());
    short.push(0);
    assert!(Wallet::restore(&version_1(&with(&short))).is_err());
}
