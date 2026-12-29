use super::*;
use crate::account::StandardAccountType;
use crate::bip32::{ChildIndex, DerivationPath, ExtendedPubKey};
use crate::crypto::test_support::{small, with_random_draws};
use crate::wallet::file::{EntrySecret, WalletParts};
use crate::wallet::imported::{
    ImportBirth, ImportError, ImportOutcome, ImportedKeys, ImportedKind,
};
use crate::{Error, Network, Seed};
use dashcore::{PrivateKey, ScriptBuf};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASS: &[u8] = b"correct horse";
const NEW_PASS: &[u8] = b"battery staple";
const ID: [u8; 32] = [0x5A; 32];
const TEST: KdfParams = KdfParams::TEST;
const POLICY: KdfPolicy = KdfPolicy::allow_weak_for_tests();
const NET: Network = Network::Testnet;

fn from_phrase(passphrase: &[u8], compat: MnemonicCompat) -> Wallet {
    let options = WalletAccountCreationOptions::Default;
    Wallet::from_phrase(PHRASE, Passphrase::from_slice(passphrase), compat, NET, options).unwrap()
}

fn hd() -> Wallet {
    from_phrase(b"", MnemonicCompat::Bip39)
}

fn seedless() -> Wallet {
    Wallet::new_seedless_with_id(NET, ID)
}

fn key(byte: u8) -> PrivateKey {
    PrivateKey::from_byte_array(&[byte; 32], NET).unwrap()
}

fn script(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&key(byte).public_key().pubkey_hash())
}

/// Two secret keys, one of them for an uncompressed public key, and a watched key.
fn filled(mut wallet: Wallet) -> Wallet {
    let uncompressed = PrivateKey {
        compressed: false,
        ..key(0xC2)
    };
    wallet.import_private_key(&key(0xC1), Some("one".into()), ImportBirth::Height(7)).unwrap();
    wallet.import_private_key(&uncompressed, None, ImportBirth::Genesis).unwrap();
    wallet.import_public_key(key(0xC3).public_key(), None, ImportBirth::Genesis);
    wallet
}

fn every_kind() -> Vec<(SecretKind, Wallet)> {
    let options = || WalletAccountCreationOptions::Default;
    let root = hd().root_extended_priv_key().unwrap().to_extended_priv_key(NET);
    vec![
        (SecretKind::Mnemonic, hd()),
        (SecretKind::MnemonicWithPassphrase, from_phrase(b"TREZOR", MnemonicCompat::Bip39)),
        (SecretKind::MnemonicWithPassphrase, from_phrase(b"\xFF\0", MnemonicCompat::DashCore)),
        (SecretKind::Seed, Wallet::from_seed(Seed::new([9; 64]), NET, options()).unwrap()),
        (SecretKind::ExtendedPrivKey, Wallet::from_extended_key(root, options()).unwrap()),
        (SecretKind::Seedless, seedless()),
    ]
}

fn encrypted(mut wallet: Wallet) -> Wallet {
    wallet.encrypt(PASS, TEST, &POLICY).unwrap();
    wallet
}

fn unlocked(wallet: Wallet) -> Wallet {
    let mut wallet = encrypted(wallet);
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    wallet
}

fn unlock(wallet: &mut Wallet, mode: UnlockMode) -> Result<UnlockOutcome, CryptoError> {
    wallet.unlock(PASS, mode, &POLICY)
}

fn bytes(wallet: &Wallet) -> Vec<u8> {
    wallet.to_bytes().unwrap()
}

fn first_key(wallet: &Wallet) -> Result<[u8; 32], Error> {
    let path: DerivationPath = "m/44'/1'/0'/0/0".parse().unwrap();
    wallet.derive_private_key(&path).map(|key| *key.to_bytes())
}

fn foreign_xpub() -> ExtendedPubKey {
    from_phrase(b"other", MnemonicCompat::Bip39).accounts.standard_bip44_accounts[&ChildIndex::ZERO]
        .account_xpub
}

fn standard(index: u32) -> AccountType {
    AccountType::Standard {
        index: ChildIndex::new_const(index),
        standard_account_type: StandardAccountType::BIP44Account,
    }
}

fn contact(index: u32) -> AccountType {
    AccountType::DashpayExternalAccount {
        index: ChildIndex::new_const(index),
        user_identity_id: [1; 32],
        friend_identity_id: [2; 32],
    }
}

#[test]
fn every_kind_of_wallet_comes_back_from_encryption() {
    for (kind, wallet) in every_kind() {
        let clear = filled(wallet);
        let mut wallet = clear.clone();
        wallet.encrypt(PASS, TEST, &POLICY).unwrap();

        // What is public is as before, also in a copy read from the file.
        let mut parts = wallet.to_parts().unwrap();
        parts.entries.reverse();
        let from_parts = Wallet::from_parts(parts).unwrap();
        let from_file = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        assert_eq!(bytes(&from_file), bytes(&wallet));
        assert_eq!(bytes(&from_parts), bytes(&wallet));
        for mut wallet in [wallet, from_file, from_parts] {
            assert_eq!(wallet.lock_state(), LockState::Locked);
            assert_eq!(wallet.encrypted().unwrap().kind(), kind);
            assert_eq!(wallet.wallet_id, clear.wallet_id);
            assert_eq!(wallet.compute_wallet_id(), clear.wallet_id);
            assert_eq!(format!("{:?}", wallet.accounts), format!("{:?}", clear.accounts));
            assert_eq!(wallet.has_seed(), clear.has_seed());
            assert_eq!(wallet.has_mnemonic(), clear.has_mnemonic());
            assert!(wallet.can_sign() && !wallet.is_watch_only());
            let root = |wallet: &Wallet| wallet.root_extended_pub_key().ok();
            assert_eq!(root(&wallet), root(&clear));
            assert_eq!(
                wallet.root_extended_pub_key_cow().ok().map(|c| c.into_owned()),
                root(&clear)
            );
            assert_eq!(wallet.backup().unwrap(), bytes(&wallet));

            let outcome = unlock(&mut wallet, UnlockMode::Full).unwrap();
            assert!(!outcome.kdf_upgraded);
            assert_eq!(wallet.try_wallet_seed_bytes(), clear.try_wallet_seed_bytes());
            assert_eq!(wallet.mnemonic_passphrase().unwrap(), clear.mnemonic_passphrase().unwrap());
            assert_eq!(first_key(&wallet).ok(), first_key(&clear).ok());
            for script in clear.imported().spendable_scripts() {
                let signing = |w: &Wallet| w.imported_signing_key(script, SecretUse::General);
                assert_eq!(signing(&wallet), signing(&clear));
                assert!(signing(&wallet).unwrap().is_some());
            }
        }
    }
}

/// Neither the file nor the parts hold a secret in clear, locked or not.
#[test]
fn encrypted_files_hold_no_secret() {
    for (_, wallet) in every_kind() {
        let clear = filled(wallet);
        let mut secrets = vec![vec![0xC1; 32], vec![0xC2; 32], b"abandon".to_vec()];
        if let Ok(root) = clear.root_extended_priv_key() {
            secrets.push(root.root_private_key.to_bytes().to_vec());
        }
        if let Some(seed) = clear.wallet_seed_bytes() {
            secrets.push(seed[..16].to_vec());
        }
        let mut wallet = clear.clone();
        wallet.encrypt(PASS, TEST, &POLICY).unwrap();
        for state in ["locked", "unlocked"] {
            let parts = wallet.to_parts().unwrap();
            let mut written = vec![bytes(&wallet), parts.core];
            for entry in parts.entries {
                assert!(!matches!(entry.secret, EntrySecret::Plain(_)));
                written.push(entry.public);
            }
            for secret in &secrets {
                let found = |bytes: &Vec<u8>| bytes.windows(secret.len()).any(|w| w == secret);
                assert!(!written.iter().any(found), "{state}: {secret:?}");
            }
            let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        }
    }
}

#[test]
fn encrypt_refuses_and_changes_nothing() {
    let refused = |wallet: &Wallet, passphrase: &[u8], params, policy: &KdfPolicy| {
        let mut copy = wallet.clone();
        let error = copy.encrypt(passphrase, params, policy).unwrap_err();
        assert_eq!(bytes(&copy), bytes(wallet));
        error
    };
    let good = filled(hd());
    assert_eq!(refused(&good, b"", TEST, &POLICY), CryptoError::EmptyPassphrase);
    assert_eq!(refused(&good, PASS, TEST, &KdfPolicy::default()), CryptoError::WeakKdf);
    let wide = KdfParams {
        t: 3,
        ..TEST
    };
    let over = CryptoError::KdfOverBudget {
        required: wide,
    };
    assert_eq!(refused(&good, PASS, wide, &small(TEST)), over);
    for draws in 0..5 {
        let error = with_random_draws(draws, || refused(&good, PASS, TEST, &POLICY));
        assert_eq!(error, CryptoError::Rng, "{draws} draws");
    }
    let locked = encrypted(hd());
    assert_eq!(refused(&locked, b"", TEST, &POLICY), CryptoError::AlreadyEncrypted);
    let mut external = hd();
    external.downgrade_to_external_signable();
    for keyless in [hd().to_watch_only(), external] {
        assert_eq!(refused(&keyless, b"", TEST, &POLICY), CryptoError::NoPrivateKeys);
    }

    let mut foreign = hd();
    foreign.add_account(standard(5), Some(foreign_xpub())).unwrap();
    assert_eq!(refused(&foreign, PASS, TEST, &POLICY), CryptoError::ForeignAccountKey(standard(5)));
    foreign.accounts.standard_bip44_accounts.remove(&ChildIndex::new_const(5));
    assert_eq!(foreign.encrypt(PASS, TEST, &POLICY), Ok(()));
}

/// The rules of Core's `CWallet::Unlock` and `Lock`.
#[test]
fn lock_states_follow_core() {
    use LockState::{Locked, Unlocked, UnlockedMixingOnly};
    use UnlockMode::{Full, MixingOnly};

    for (from, passphrase, mode, want, to) in [
        (Locked, PASS, Full, Ok(()), Unlocked),
        (Locked, PASS, MixingOnly, Ok(()), UnlockedMixingOnly),
        (Locked, NEW_PASS, Full, Err(CryptoError::IncorrectPassphrase), Locked),
        (Locked, b"", Full, Err(CryptoError::EmptyPassphrase), Locked),
        (UnlockedMixingOnly, PASS, MixingOnly, Ok(()), UnlockedMixingOnly),
        (
            UnlockedMixingOnly,
            NEW_PASS,
            MixingOnly,
            Err(CryptoError::IncorrectPassphrase),
            UnlockedMixingOnly,
        ),
        (UnlockedMixingOnly, PASS, Full, Ok(()), Unlocked),
        (Unlocked, PASS, Full, Ok(()), Unlocked),
        (Unlocked, NEW_PASS, Full, Err(CryptoError::IncorrectPassphrase), Unlocked),
        (Unlocked, b"", Full, Err(CryptoError::EmptyPassphrase), Unlocked),
        (Unlocked, PASS, MixingOnly, Err(CryptoError::AlreadyUnlocked), Unlocked),
    ] {
        let mut wallet = in_state(from);
        assert_eq!(wallet.unlock(passphrase, mode, &POLICY).map(drop), want, "{from:?} {mode:?}");
        assert_eq!(wallet.lock_state(), to, "{from:?} {mode:?}");
    }
    for (from, to) in
        [(Locked, Locked), (UnlockedMixingOnly, UnlockedMixingOnly), (Unlocked, UnlockedMixingOnly)]
    {
        let mut wallet = in_state(from);
        wallet.lock_to_mixing_only();
        assert_eq!(wallet.lock_state(), to);
        let mut wallet = in_state(from);
        wallet.lock();
        assert_eq!(wallet.lock_state(), Locked);
    }

    let mut wallet = hd();
    wallet.lock();
    wallet.lock_to_mixing_only();
    assert_eq!(wallet.lock_state(), LockState::Unencrypted);
    assert_eq!(unlock(&mut wallet, Full), Err(CryptoError::NotEncrypted));
    let changed = wallet.change_passphrase(PASS, NEW_PASS, TEST, &POLICY);
    assert_eq!(changed, Err(CryptoError::NotEncrypted));
}

fn in_state(state: LockState) -> Wallet {
    let mut wallet = encrypted(filled(hd()));
    let mode = match state {
        LockState::Locked => None,
        LockState::UnlockedMixingOnly => Some(UnlockMode::MixingOnly),
        LockState::Unlocked => Some(UnlockMode::Full),
        LockState::Unencrypted => panic!("not encrypted"),
    };
    if let Some(mode) = mode {
        let _ = unlock(&mut wallet, mode).unwrap();
    }
    assert_eq!(wallet.lock_state(), state);
    wallet
}

#[test]
fn secrets_need_an_unlocked_wallet() {
    for (state, error) in [
        (LockState::Locked, CryptoError::Locked),
        (LockState::UnlockedMixingOnly, CryptoError::MixingOnly),
    ] {
        let mut wallet = in_state(state);
        let before = bytes(&wallet);
        let is_locked = |result: Result<(), Error>| {
            assert!(matches!(&result, Err(Error::InvalidState(m)) if m == "wallet is locked"));
        };
        is_locked(first_key(&wallet).map(drop));
        is_locked(wallet.root_extended_priv_key().map(drop));
        is_locked(wallet.add_account(standard(5), None));
        is_locked(wallet.add_account(standard(5), Some(foreign_xpub())));
        assert!(wallet.mnemonic_passphrase().is_err());
        assert!(wallet.wallet_seed_bytes().is_none());
        let kind = |result: Result<(), CryptoError>| result.unwrap_err();
        assert_eq!(kind(wallet.try_wallet_seed_bytes().map(drop)), error);
        assert_eq!(kind(wallet.require(SecretUse::General)), error);
        let signing = wallet.imported_signing_key(&script(0xC1), SecretUse::MessageSign);
        assert_eq!(kind(signing.map(drop)), error);
        assert_eq!(kind(wallet.seal_record(128, ID, b"x").map(drop)), error);
        let imported = wallet.import_private_key(&key(1), None, ImportBirth::Genesis);
        assert!(matches!(imported, Err(ImportError::Locked(_))));
        assert!(wallet.remove_imported(&script(0xC1)).is_err());
        assert_eq!(bytes(&wallet), before);

        // What needs no secret works.
        wallet.import_public_key(key(1).public_key(), None, ImportBirth::Genesis);
        assert_eq!(wallet.remove_imported(&script(1)), Ok(true));
        assert_eq!(wallet.remove_imported(&script(9)), Ok(false));
        assert_eq!(bytes(&wallet), before);
        assert!(wallet.imported().get(&script(0xC1)).unwrap().is_spendable());
    }
    // Mixing may use an imported key while the wallet is unlocked for it.
    let mixing = in_state(LockState::UnlockedMixingOnly);
    let secret = mixing.imported_signing_key(&script(0xC1), SecretUse::CoinJoin).unwrap();
    assert_eq!(secret.map(|s| *s), Some([0xC1; 32]));
}

#[test]
fn a_use_opens_the_secrets_or_not() {
    use LockState::{Locked, Unlocked, UnlockedMixingOnly};
    use SecretUse::{CoinJoin, Export, General, KeyPoolTopUp, MessageSign};

    let clear = filled(hd());
    let root = clear.root_extended_priv_key().unwrap().to_extended_priv_key(NET);
    for use_ in [General, CoinJoin, KeyPoolTopUp, Export, MessageSign] {
        assert_eq!(clear.root_key_for(use_), Ok(root.clone()));
        assert!(matches!(clear.wallet_type_for(use_), Ok(WalletType::Mnemonic { .. })));
        for state in [Locked, UnlockedMixingOnly, Unlocked] {
            let wallet = in_state(state);
            let opened = wallet.wallet_type_for(use_).map(|kind| {
                assert!(matches!(kind, WalletType::Mnemonic { .. }));
            });
            assert_eq!(opened, wallet.require(use_), "{state:?} {use_:?}");
            let want = match opened {
                Ok(()) => Ok(root.clone()),
                Err(_) => Err(Error::InvalidState("wallet is locked".into())),
            };
            assert_eq!(wallet.root_key_for(use_), want, "{state:?} {use_:?}");
        }
        // It has nothing to hide, and no root key.
        assert!(seedless().wallet_type_for(use_).is_ok());
        assert!(seedless().root_key_for(use_).is_err());
    }
}

#[test]
fn changing_the_passphrase_follows_core() {
    use LockState::{Locked, Unlocked, UnlockedMixingOnly};

    for from in [Locked, UnlockedMixingOnly, Unlocked] {
        let mut wallet = in_state(from);
        let old = wallet.clone();
        wallet.change_passphrase(PASS, NEW_PASS, TEST, &POLICY).unwrap();
        assert_eq!(wallet.lock_state(), from);
        assert_eq!(first_key(&wallet).is_ok(), from == Unlocked);
        assert_eq!(wallet.encrypted().unwrap().secret, old.encrypted().unwrap().secret);
        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        assert_eq!(unlock(&mut stored, UnlockMode::Full), Err(CryptoError::IncorrectPassphrase));
        assert!(stored.unlock(NEW_PASS, UnlockMode::Full, &POLICY).is_ok());
        assert_eq!(first_key(&stored).unwrap(), first_key(&hd()).unwrap());

        // A wrong passphrase leaves the wallet locked; bad arguments leave it alone.
        for (old_pass, new_pass, policy, error, to) in [
            (NEW_PASS, PASS, POLICY, CryptoError::IncorrectPassphrase, Locked),
            (PASS, b"", POLICY, CryptoError::EmptyPassphrase, from),
            (b"", NEW_PASS, POLICY, CryptoError::EmptyPassphrase, from),
            (PASS, NEW_PASS, KdfPolicy::default(), CryptoError::WeakKdf, from),
        ] {
            let mut wallet = in_state(from);
            let before = bytes(&wallet);
            let refused = wallet.change_passphrase(old_pass, new_pass, TEST, &policy);
            assert_eq!(refused, Err(error));
            assert_eq!((wallet.lock_state(), bytes(&wallet)), (to, before));
        }
    }

    // Neither does a stored KDF that costs too much.
    let mut wallet = filled(hd());
    let wide = KdfParams {
        t: 3,
        ..TEST
    };
    wallet.encrypt(PASS, wide, &POLICY).unwrap();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    let refused = wallet.change_passphrase(PASS, NEW_PASS, TEST, &small(TEST));
    assert!(matches!(refused, Err(CryptoError::KdfOverBudget { .. })));
    assert_eq!(wallet.lock_state(), Unlocked);
}

#[test]
fn unlocking_strengthens_a_weak_kdf() {
    let stronger = KdfParams {
        t: 2,
        ..TEST
    };
    let mut wallet = encrypted(filled(hd()));
    let secret = wallet.encrypted().unwrap().secret.clone();
    let params = |wallet: &Wallet| wallet.encrypted().unwrap().master_key_record().kdf_params();
    assert_eq!(params(&wallet), TEST);
    let policy = small(stronger);

    let wrong = wallet.unlock(NEW_PASS, UnlockMode::Full, &policy);
    assert_eq!((wrong, params(&wallet)), (Err(CryptoError::IncorrectPassphrase), TEST));
    // Without randomness the wallet still opens, as it was.
    let mut same = wallet.clone();
    let outcome = with_random_draws(0, || same.unlock(PASS, UnlockMode::Full, &policy)).unwrap();
    assert_eq!((outcome.kdf_upgraded, params(&same)), (false, TEST));

    let outcome = wallet.unlock(PASS, UnlockMode::MixingOnly, &policy).unwrap();
    assert!(outcome.kdf_upgraded);
    assert_eq!(params(&wallet), stronger);
    assert_eq!(wallet.encrypted().unwrap().secret, secret);
    let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
    assert!(!stored.unlock(PASS, UnlockMode::Full, &policy).unwrap().kdf_upgraded);

    // An unlocked wallet stays as it is.
    let mut open = encrypted(filled(hd()));
    let _ = unlock(&mut open, UnlockMode::Full).unwrap();
    assert!(!open.unlock(PASS, UnlockMode::Full, &policy).unwrap().kdf_upgraded);
    assert_eq!((params(&open), open.lock_state()), (TEST, LockState::Unlocked));
}

#[test]
fn a_changed_file_does_not_unlock() {
    let good = encrypted(filled(hd()));
    let refused = |wallet: &Wallet| {
        // As an attacker would: through the file. An unlocked wallet is not checked again.
        let mut wallet = Wallet::from_bytes(&bytes(wallet)).unwrap();
        let error = unlock(&mut wallet, UnlockMode::Full).unwrap_err();
        assert_eq!(wallet.lock_state(), LockState::Locked);
        error
    };
    let tampered = CryptoError::Tampered;

    let mut wallet = good.clone();
    wallet.accounts.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap().account_xpub =
        foreign_xpub();
    let account = tampered(TamperKind::Account(standard(0)));
    assert_eq!(refused(&wallet), account);
    // Without the account it unlocks, and gets the right one back.
    wallet.accounts.standard_bip44_accounts.remove(&ChildIndex::ZERO);
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    wallet.add_account(standard(0), None).unwrap();
    assert_eq!(format!("{:?}", wallet.accounts), format!("{:?}", hd().accounts));

    // Relabelled as a contact's, whose key nobody can check.
    let mut wallet = good.clone();
    let slot = wallet.accounts.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap();
    (slot.account_type, slot.account_xpub) = (contact(0), foreign_xpub());
    assert_eq!(refused(&wallet), account);

    let mut wallet = good.clone();
    let other = encrypted(from_phrase(b"other", MnemonicCompat::Bip39));
    let root_xpub = other.encrypted().unwrap().root_xpub.clone();
    wallet.encrypted_mut().unwrap().root_xpub = root_xpub;
    assert_eq!(refused(&wallet), tampered(TamperKind::RootKey));
    let mut wallet = good.clone();
    wallet.encrypted_mut().unwrap().kind = SecretKind::Seed;
    assert_eq!(refused(&wallet), tampered(TamperKind::RootKey));

    // A key taken out, or turned into a watched one.
    let mut wallet = good.clone();
    let mut parts = wallet.to_parts().unwrap();
    parts.entries.retain(|entry| entry.script != script(0xC1));
    let removed = Wallet::from_parts(parts).unwrap();
    assert_eq!(refused(&removed), tampered(TamperKind::ImportedKeys));
    wallet.imported.drop_secrets();
    assert_eq!(refused(&wallet), tampered(TamperKind::ImportedKeys));

    let mut damaged = bytes(&good);
    let secret = good.encrypted().unwrap().secret.as_bytes();
    let at = damaged.windows(secret.len()).position(|w| w == secret).unwrap();
    damaged[at + 100] ^= 1;
    assert_eq!(refused(&Wallet::from_bytes(&damaged).unwrap()), CryptoError::Corrupt);

    // Another wallet's records.
    let mut wallet = good.clone();
    wallet.encrypted_mut().unwrap().master = other.encrypted().unwrap().master.clone();
    assert_eq!(refused(&wallet), CryptoError::IncorrectPassphrase);

    // A wallet unlocked for mixing that fails the check is locked.
    let mut wallet = good.clone();
    let _ = unlock(&mut wallet, UnlockMode::MixingOnly).unwrap();
    wallet.accounts.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap().account_xpub =
        foreign_xpub();
    assert_eq!(unlock(&mut wallet, UnlockMode::Full), Err(account));
    assert_eq!(wallet.lock_state(), LockState::Locked);
}

/// A damaged file does not load, or does not unlock, or the damage is in a part nothing can
/// check, such as a birth. It never gives another key.
#[test]
fn damaged_encrypted_files_never_read_as_something_else() {
    let mut wallet = seedless();
    wallet.import_private_key(&key(0xC1), None, ImportBirth::Genesis).unwrap();
    let good = bytes(&encrypted(wallet));
    let mut unlocked = 0;
    for len in 0..good.len() {
        assert!(Wallet::from_bytes(&good[..len]).is_err(), "{len} bytes");
    }
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1 << (at % 8);
        let Ok(mut wallet) = Wallet::from_bytes(&bad) else {
            continue;
        };
        // A length that takes in the empty places of accounts makes it a file of an older build,
        // which had none. The record with that length does not open.
        let places = bytes(&wallet).len() - bad.len();
        assert!(places <= 2 && (places > 0 || bytes(&wallet) == bad), "byte {at}");
        // Allows no more work than the wallet asks for undamaged.
        if wallet.unlock(PASS, UnlockMode::Full, &small(TEST)).is_ok() {
            unlocked += 1;
            assert_eq!(places, 0, "byte {at}");
            assert_eq!(wallet.imported().spendable_scripts().next(), Some(&script(0xC1)));
            let secret = wallet.imported_signing_key(&script(0xC1), SecretUse::General);
            assert!(secret.is_err() || secret == Ok(Some(Zeroizing::new([0xC1; 32]))));
        }
    }
    assert!(unlocked > 0, "the sealed key itself is only opened when it signs");
}

/// What the wallet's secrets cannot confirm by themselves, its sealed settings do.
#[test]
fn changed_settings_do_not_unlock() {
    let given = |mut wallet: Wallet| {
        wallet.add_account(standard(0), Some(foreign_xpub())).unwrap();
        wallet
    };
    let settings = Err(CryptoError::Tampered(TamperKind::Settings));
    let after = |wallet: &Wallet, edit: &dyn Fn(&mut Wallet)| {
        let mut wallet = wallet.clone();
        edit(&mut wallet);
        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        let mut parts = Wallet::from_parts(wallet.to_parts().unwrap()).unwrap();
        let result = unlock(&mut stored, UnlockMode::Full).map(drop);
        assert_eq!(unlock(&mut parts, UnlockMode::Full).map(drop), result);
        result
    };

    // An account given before the wallet was encrypted, or after.
    let mut later = unlocked(filled(seedless()));
    later.add_account(standard(0), Some(foreign_xpub())).unwrap();
    for wallet in [encrypted(given(filled(seedless()))), later] {
        assert_eq!(after(&wallet, &|_| {}), Ok(()));
        let other = hd().accounts.standard_bip44_accounts[&ChildIndex::ZERO].account_xpub;
        let swap = |wallet: &mut Wallet| {
            wallet
                .accounts
                .standard_bip44_accounts
                .get_mut(&ChildIndex::ZERO)
                .unwrap()
                .account_xpub = other;
        };
        assert_eq!(after(&wallet, &swap), settings);
        let remove = |wallet: &mut Wallet| {
            wallet.accounts.standard_bip44_accounts.remove(&ChildIndex::ZERO);
        };
        assert_eq!(after(&wallet, &remove), settings);
    }
    let add = |wallet: &mut Wallet| {
        wallet.accounts = given_account();
    };
    assert_eq!(after(&encrypted(filled(seedless())), &add), settings);

    // The network, also between test networks and without an account to show it.
    let bare = |wallet: &Wallet| {
        let mut wallet = wallet.clone();
        wallet.accounts = AccountCollection::new();
        encrypted(wallet)
    };
    for wallet in [bare(&hd()), bare(&seedless())] {
        assert_eq!(after(&wallet, &|_| {}), Ok(()));
        for network in [Network::Mainnet, Network::Devnet, Network::Regtest] {
            assert_eq!(after(&wallet, &|wallet| wallet.network = network), settings);
        }
    }
    // Whether an upgraded wallet keeps its ID.
    let mut upgraded = encrypted(seedless());
    upgrade(&mut upgraded, PASS, PHRASE, &POLICY).unwrap();
    assert_eq!(after(&upgraded, &|_| {}), Ok(()));
    assert_eq!(after(&upgraded, &|wallet| wallet.stored_id = false), settings);
}

/// Taking out an account the wallet's secret names takes a full unlock, and the wallet then
/// unlocks, and can get a seed.
#[test]
fn a_given_account_can_be_removed_again() {
    let mut wallet = unlocked(seedless());
    wallet.add_account(standard(0), Some(foreign_xpub())).unwrap();
    wallet.add_account(contact(0), Some(foreign_xpub())).unwrap();
    let mut wallet = Wallet::from_bytes(&bytes(&wallet)).unwrap();
    for mode in [None, Some(UnlockMode::MixingOnly)] {
        if let Some(mode) = mode {
            let _ = unlock(&mut wallet, mode).unwrap();
        }
        let before = bytes(&wallet);
        assert!(matches!(wallet.remove_account(&standard(0)), Err(Error::InvalidState(_))));
        assert_eq!(bytes(&wallet), before);
        assert_eq!(wallet.remove_account(&standard(1)), Ok(false));
    }
    assert_eq!(wallet.remove_account(&contact(0)), Ok(true));
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    let refused = upgrade(&mut wallet, PASS, PHRASE, &POLICY);
    assert!(matches!(refused, Err(UpgradeError::HasAccounts)));
    assert_eq!(wallet.remove_account(&standard(0)), Ok(true));
    let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
    let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
    upgrade(&mut stored, PASS, PHRASE, &POLICY).unwrap();

    // An account of the wallet's own goes while the wallet is locked.
    let mut own = encrypted(hd());
    assert_eq!(own.remove_account(&standard(0)), Ok(true));
    assert!(unlock(&mut own, UnlockMode::Full).is_ok());
}

/// Whatever the file says in public, the owner gets the secrets out.
#[test]
fn secrets_come_out_of_a_wallet_that_does_not_unlock() {
    let entry = |byte: u8| {
        let mut wallet = encrypted(seedless());
        let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        wallet.import_private_key(&key(byte), None, ImportBirth::Genesis).unwrap();
        wallet.to_parts().unwrap().entries.remove(0)
    };
    let mut kept = Wallet::new_seedless_with_id(NET, ID);
    let options = WalletAccountCreationOptions::Default;
    let no_pass = Passphrase::from_slice(b"");
    kept.upgrade_to_hd(PHRASE, MnemonicCompat::Bip39, no_pass, options).unwrap();
    let wallets = every_kind().into_iter().map(|(_, wallet)| wallet).chain([kept]);
    for clear in wallets {
        let clear = filled(clear);
        let mut wallet = encrypted(clear.clone());
        let mut parts = wallet.to_parts().unwrap();
        parts.entries.retain(|entry| entry.script != script(0xC1));
        parts.entries.push(entry(9));
        wallet = Wallet::from_parts(parts).unwrap();
        wallet.accounts = given_account();
        let before = bytes(&wallet);
        let refused = unlock(&mut wallet, UnlockMode::Full);
        assert_eq!(refused, Err(CryptoError::Tampered(TamperKind::ImportedKeys)));

        let RecoveredSecrets {
            wallet: recovered,
            root_lost,
            lost_keys: lost,
            ..
        } = wallet.recover_secrets(PASS, &POLICY, &[]).unwrap();
        assert!(!root_lost);
        assert_eq!(lost, [script(9)]);
        assert_eq!((wallet.lock_state(), bytes(&wallet)), (LockState::Locked, before));
        assert_eq!(recovered.lock_state(), LockState::Unencrypted);
        assert_eq!(recovered.compute_wallet_id(), clear.wallet_id);
        assert_eq!(recovered.accounts.count(), 0);
        assert_eq!(recovered.try_wallet_seed_bytes(), clear.try_wallet_seed_bytes());
        assert_eq!(first_key(&recovered).ok(), first_key(&clear).ok());
        // What the wallet lost stays lost; another wallet's key is only watched.
        let held = recovered.imported();
        assert!(held.get(&script(0xC1)).is_none());
        assert!(!held.get(&script(9)).unwrap().is_spendable());
        assert!(!held.get(&script(0xC3)).unwrap().is_spendable());
        for script in clear.imported().spendable_scripts() {
            let secret = recovered.imported_signing_key(script, SecretUse::General).unwrap();
            let held = held.get(script).is_some();
            assert_eq!(secret.map(|s| *s), held.then_some([0xC2; 32]));
        }
        let mut again = Wallet::from_bytes(&bytes(&recovered)).unwrap();
        assert_eq!(again.compute_wallet_id(), clear.wallet_id);
        again.encrypt(NEW_PASS, TEST, &POLICY).unwrap();
        assert!(again.unlock(NEW_PASS, UnlockMode::Full, &POLICY).is_ok());
    }

    // A wallet that has its root key derives its ID again.
    assert!(!encrypted(hd()).recover_secrets(PASS, &POLICY, &[]).unwrap().wallet.keeps_id());

    let wallet = encrypted(hd());
    let recover = |wallet: &Wallet, passphrase| wallet.recover_secrets(passphrase, &POLICY, &[]);
    assert_eq!(recover(&hd(), PASS).map(drop), Err(CryptoError::NotEncrypted));
    assert_eq!(recover(&wallet, b"").map(drop), Err(CryptoError::EmptyPassphrase));
    assert_eq!(recover(&wallet, NEW_PASS).map(drop), Err(CryptoError::IncorrectPassphrase));
}

/// The application's own records come out too, and a root that is damaged costs only itself.
#[test]
fn each_secret_comes_out_on_its_own() {
    let sealed = |wallet: &Wallet| wallet.seal_record(200, [3; 32], b"channel secret").unwrap();
    let mut wallet = unlocked(hd());
    wallet.import_private_key(&key(4), None, ImportBirth::Genesis).unwrap();
    let theirs = sealed(&unlocked(from_phrase(b"x", MnemonicCompat::Bip39)));
    let ours = sealed(&wallet);
    let WalletType::Encrypted(own) = &mut wallet.wallet_type else {
        panic!("it is encrypted");
    };
    let records = [theirs.clone(), ours, own.secret.clone()];
    for root_lost in [false, true] {
        if root_lost {
            let WalletType::Encrypted(own) = &mut wallet.wallet_type else {
                panic!("it is encrypted");
            };
            own.secret = theirs.clone();
        }
        wallet.lock();
        let before = bytes(&wallet);
        let recovered = wallet.recover_secrets(PASS, &POLICY, &records).unwrap();
        let opened: Vec<_> =
            recovered.records.into_iter().map(|record| record.map(|r| r.to_vec())).collect();
        assert_eq!(opened, [None, Some(b"channel secret".to_vec()), None]);
        assert_eq!((recovered.root_lost, recovered.lost_keys), (root_lost, vec![]));
        assert_eq!((wallet.lock_state(), bytes(&wallet)), (LockState::Locked, before));
        let new = recovered.wallet;
        assert_eq!(matches!(new.wallet_type, WalletType::Seedless), root_lost);
        assert_eq!(new.compute_wallet_id(), wallet.wallet_id);
        let secret = new.imported_signing_key(&script(4), SecretUse::General).unwrap();
        assert_eq!(secret.as_deref(), Some(&[4; 32]));
        assert_eq!(bytes(&Wallet::from_bytes(&bytes(&new)).unwrap()), bytes(&new));
    }
}

/// An imported key under another key's public key, which no import makes.
#[test]
fn recovery_only_watches_a_key_that_is_not_its_entrys() {
    let mut clear = hd();
    clear.import_private_key(&key(4), None, ImportBirth::Genesis).unwrap();
    let mut entry = clear.imported.entries().next().unwrap().clone();
    let ImportedKind::PrivateKey {
        secret,
        ..
    } = &mut entry.kind
    else {
        panic!("a secret key was imported");
    };
    *secret = ImportedSecret::Plain(Box::new(Zeroizing::new([5; 32])));
    clear.imported = ImportedKeys::default();
    assert!(clear.imported.load(entry));

    let sealed = encrypted(clear.clone());
    let mut in_clear = sealed.clone();
    in_clear.imported = clear.imported.clone();
    for wallet in [sealed, in_clear] {
        let RecoveredSecrets {
            wallet: recovered,
            root_lost,
            lost_keys: lost,
            ..
        } = wallet.recover_secrets(PASS, &POLICY, &[]).unwrap();
        assert!(!root_lost);
        assert_eq!(lost, [script(4)]);
        for script in [script(4), ScriptBuf::new_p2pk(&key(4).public_key())] {
            assert!(!recovered.imported().get(&script).unwrap().is_spendable());
        }
    }
}

fn given_account() -> AccountCollection {
    let mut wallet = seedless();
    wallet.add_account(standard(0), Some(foreign_xpub())).unwrap();
    wallet.accounts.clone()
}

/// A caller can set the wallet type of a watch-only wallet, which has no flag for its ID.
#[test]
fn a_seedless_wallet_always_keeps_its_id() {
    let mut wallet = Wallet::new_watch_only(NET, ID, AccountCollection::new());
    wallet.wallet_type = WalletType::Seedless;
    for wallet in [encrypted(wallet.clone()), wallet] {
        assert_eq!(wallet.compute_wallet_id(), ID);
        assert_eq!(Wallet::from_bytes(&bytes(&wallet)).unwrap().compute_wallet_id(), ID);
    }
    let mut wallet = encrypted({
        let mut wallet = Wallet::new_watch_only(NET, ID, AccountCollection::new());
        wallet.wallet_type = WalletType::Seedless;
        wallet
    });
    upgrade(&mut wallet, PASS, PHRASE, &POLICY).unwrap();
    assert_eq!(wallet.compute_wallet_id(), ID);
    assert!(unlock(&mut wallet, UnlockMode::Full).is_ok());
}

/// A key that is sealed under a master key which is gone cannot be encrypted again.
#[test]
fn encrypt_refuses_keys_that_are_sealed_already() {
    let mut wallet = encrypted(filled(hd()));
    wallet.wallet_type = hd().wallet_type.clone();
    assert_eq!(wallet.encrypt(PASS, TEST, &POLICY), Err(CryptoError::Corrupt));
}

#[test]
fn entries_need_their_own_record() {
    let wallet = encrypted(filled(hd()));
    let parts = |edit: fn(&mut WalletParts)| {
        let mut parts = wallet.to_parts().unwrap();
        edit(&mut parts);
        Wallet::from_parts(parts).is_ok()
    };
    assert!(parts(|_| {}));
    // Swapped, missing, in clear, and on a watched entry.
    let keys = |parts: &WalletParts| -> Vec<usize> {
        let sealed = |i: &usize| matches!(parts.entries[*i].secret, EntrySecret::Sealed(_));
        (0..parts.entries.len()).filter(sealed).collect()
    };
    assert_eq!(keys(&wallet.to_parts().unwrap()).len(), 2);
    let swap = |a: usize, b: usize| {
        let mut parts = wallet.to_parts().unwrap();
        let first = core::mem::replace(&mut parts.entries[a].secret, EntrySecret::None);
        let second = core::mem::replace(&mut parts.entries[b].secret, first);
        parts.entries[a].secret = second;
        Wallet::from_parts(parts).is_ok()
    };
    let with = |i: usize, secret: EntrySecret| {
        let mut parts = wallet.to_parts().unwrap();
        parts.entries[i].secret = secret;
        Wallet::from_parts(parts).is_ok()
    };
    let sealed = keys(&wallet.to_parts().unwrap());
    let watched = (0..3).find(|i| !sealed.contains(i)).unwrap();
    assert!(!swap(sealed[0], sealed[1]));
    assert!(!swap(sealed[0], watched));
    assert!(!with(sealed[0], EntrySecret::None));
    assert!(!with(sealed[0], EntrySecret::Plain(Box::new(Zeroizing::new([0xC1; 32])))));
    // An application's record under the key's ID, and in place of the wallet's secret.
    let other = {
        let mut wallet = wallet.clone();
        let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        let id = wallet.imported.get(&script(0xC1)).unwrap().record_id();
        wallet.seal_record(200, id, &[0xC1; 33]).unwrap()
    };
    let at = wallet.to_parts().unwrap().entries.iter().position(|e| e.script == script(0xC1));
    assert!(!with(at.unwrap(), EntrySecret::Sealed(other.clone())));
    let mut replaced = wallet.clone();
    replaced.encrypted_mut().unwrap().secret = other;
    assert!(Wallet::from_bytes(&bytes(&replaced)).is_err());
    // Another wallet's key, which loads.
    let mut stranger = seedless();
    stranger.import_private_key(&key(9), None, ImportBirth::Genesis).unwrap();
    let mut added = wallet.to_parts().unwrap();
    added.entries.extend(encrypted(stranger).to_parts().unwrap().entries);
    let refused = unlock(&mut Wallet::from_parts(added).unwrap(), UnlockMode::Full);
    assert_eq!(refused, Err(CryptoError::Tampered(TamperKind::ImportedKeys)));
    // A sealed key in a wallet that is not encrypted.
    let mut mixed = filled(hd()).to_parts().unwrap();
    mixed.entries = wallet.to_parts().unwrap().entries;
    assert!(Wallet::from_parts(mixed).is_err());
}

#[test]
fn accounts_of_an_encrypted_wallet_can_be_checked() {
    let own = {
        let mut wallet = hd();
        wallet.add_account(standard(5), None).unwrap();
        wallet.accounts.standard_bip44_accounts[&ChildIndex::new_const(5)].account_xpub
    };
    let mut wallet = encrypted(hd());
    wallet.add_account(contact(0), Some(foreign_xpub())).unwrap();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    let foreign = wallet.add_account(standard(5), Some(foreign_xpub()));
    assert!(matches!(foreign, Err(Error::InvalidParameter(_))));
    wallet.add_account(standard(5), Some(own)).unwrap();
    wallet.add_account(standard(6), None).unwrap();
    wallet.lock();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();

    // Without a seed the wallet takes any key, while it can seal which.
    let mut wallet = encrypted(seedless());
    wallet.add_account(contact(0), Some(foreign_xpub())).unwrap();
    let before = bytes(&wallet);
    assert!(wallet.add_account(standard(0), Some(foreign_xpub())).is_err());
    let _ = unlock(&mut wallet, UnlockMode::MixingOnly).unwrap();
    assert!(wallet.add_account(standard(0), Some(foreign_xpub())).is_err());
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    let refused =
        with_random_draws(0, || wallet.add_account(standard(0), Some(foreign_xpub())).is_err());
    assert!(refused);
    assert_eq!(bytes(&wallet), before);
    wallet.add_account(standard(0), Some(foreign_xpub())).unwrap();
    wallet.add_account(AccountType::ProviderOwnerKeys, Some(own)).unwrap();
    wallet.lock();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
}

#[cfg(all(feature = "bls", feature = "eddsa"))]
#[test]
fn seed_accounts_of_an_encrypted_wallet_can_be_checked() {
    let (bls, eddsa) = (AccountType::ProviderOperatorKeys, AccountType::ProviderPlatformKeys);
    let without = |mut wallet: Wallet| {
        wallet.accounts.provider_operator_keys = None;
        wallet.accounts.provider_platform_keys = None;
        wallet
    };
    let seed = hd().wallet_seed_bytes().unwrap();
    let mut wallet = encrypted(without(hd()));
    assert!(wallet.add_bls_account(bls, Some(&seed[..])).is_err());
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    assert!(wallet.add_bls_account(bls, Some(&[7; 64])).is_err());
    assert!(wallet.add_eddsa_account(eddsa, Some(&[7; 64])).is_err());
    wallet.add_bls_account(bls, Some(&seed[..])).unwrap();
    wallet.add_eddsa_account(eddsa, None).unwrap();
    wallet.lock();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();

    // A wallet without a seed of its own takes any, while it can seal which.
    let root = hd().root_extended_priv_key().unwrap().to_extended_priv_key(NET);
    let options = WalletAccountCreationOptions::Default;
    let mut wallet = encrypted(Wallet::from_extended_key(root, options).unwrap());
    assert!(wallet.add_bls_account(bls, Some(&[7; 64])).is_err());
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    wallet.add_bls_account(bls, Some(&[7; 64])).unwrap();
    wallet.add_eddsa_account(eddsa, Some(&[7; 64])).unwrap();
    wallet.lock();
    let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
    wallet.accounts.provider_operator_keys = hd().accounts.provider_operator_keys.clone();
    wallet.lock();
    let refused = unlock(&mut wallet, UnlockMode::Full);
    assert_eq!(refused, Err(CryptoError::Tampered(TamperKind::Settings)));
}

#[test]
fn imports_into_an_unlocked_wallet_are_sealed() {
    let genesis = ImportBirth::Genesis;
    let mut wallet = unlocked(filled(hd()));
    wallet.import_public_key(key(1).public_key(), Some("mine".into()), genesis);
    let batch = [key(1), key(2), key(2), key(0xC1)].map(|key| (key, None, genesis));

    let before = bytes(&wallet);
    for draws in 0..5 {
        let refused = with_random_draws(draws, || wallet.import_private_keys(batch.clone()));
        assert_eq!(refused, Err(ImportError::Locked(CryptoError::Rng)), "{draws} draws");
        assert_eq!(bytes(&wallet), before);
        assert_eq!(wallet.lock_state(), LockState::Unlocked);
    }
    use ImportOutcome::{Added, AlreadyPresent, Updated, UpgradedToSpendable};
    let outcomes = wallet.import_private_keys(batch).unwrap();
    // The last one learned an earlier birth.
    assert_eq!(outcomes, [UpgradedToSpendable, Added, AlreadyPresent, Updated]);

    let stored = bytes(&wallet);
    assert!(!stored.windows(32).any(|w| w == [1; 32] || w == [2; 32]));
    let mut stored = Wallet::from_bytes(&stored).unwrap();
    let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
    for byte in [1, 2, 0xC1] {
        let secret = stored.imported_signing_key(&script(byte), SecretUse::General).unwrap();
        assert_eq!(secret.map(|s| *s), Some([byte; 32]));
    }
    assert_eq!(stored.imported().get(&script(1)).unwrap().label.as_deref(), Some("mine"));

    let before = bytes(&stored);
    let refused = with_random_draws(0, || stored.remove_imported(&script(1)));
    assert_eq!((refused.is_err(), bytes(&stored)), (true, before));
    assert_eq!(stored.remove_imported(&script(1)), Ok(true));
    stored.lock();
    let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
    assert!(stored.imported().get(&script(1)).is_none());

    // The entry and the core part belong together.
    let old_core = Wallet::from_bytes(&bytes(&encrypted(hd()))).unwrap().core_part().unwrap();
    let entries = wallet.to_parts().unwrap().entries;
    let mut torn = Wallet::from_parts(WalletParts {
        core: old_core,
        entries,
    })
    .unwrap();
    let error = unlock(&mut torn, UnlockMode::Full).unwrap_err();
    assert_eq!(error, CryptoError::Tampered(TamperKind::ImportedKeys));
}

#[test]
fn copies_without_secrets_drop_sealed_ones() {
    for state in [LockState::Locked, LockState::Unlocked] {
        let mut external = in_state(state);
        external.downgrade_to_external_signable();
        for wallet in [in_state(state).to_watch_only(), external] {
            assert_eq!(wallet.lock_state(), LockState::Unencrypted);
            assert_eq!(wallet.imported().spendable_scripts().count(), 0);
            assert_eq!(wallet.imported().len(), 3);
            assert!(!bytes(&wallet).windows(4).any(|w| w == b"KWSR" || w == b"KWMK"));
        }
    }
}

#[test]
fn copies_are_locked_and_debug_shows_no_secret() {
    let wallet = unlocked(filled(from_phrase(b"hunter2", MnemonicCompat::Bip39)));
    let copy = wallet.clone();
    assert_eq!(copy.lock_state(), LockState::Locked);
    assert_eq!(wallet.lock_state(), LockState::Unlocked);
    assert_eq!(bytes(&copy), bytes(&wallet));

    let key = first_key(&wallet).unwrap();
    let master = wallet.master_key(SecretUse::General).unwrap().expose_for_tests();
    for shown in [format!("{wallet:?}"), format!("{wallet:#?}")] {
        let shown = shown.replace(char::is_whitespace, "");
        for secret in [&key[..], &master[..], &[0xC1; 32], b"hunter2", b"abandon"] {
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let list: String = secret.iter().map(|b| format!("{b},")).collect();
            assert!(!shown.contains(&hex) && !shown.contains(&list[..list.len() - 1]));
        }
        assert!(!shown.contains("hunter2") && !shown.contains("abandon"));
        assert!(shown.contains("EncryptedWallet{kind:MnemonicWithPassphrase,state:Unlocked"));
    }
}

fn upgrade(
    wallet: &mut Wallet,
    wallet_passphrase: &[u8],
    phrase: &str,
    policy: &KdfPolicy,
) -> Result<(), UpgradeError> {
    wallet.upgrade_to_hd_encrypted(
        wallet_passphrase,
        phrase,
        MnemonicCompat::DashCore,
        Passphrase::from_slice(b"seed pass"),
        WalletAccountCreationOptions::Default,
        policy,
    )
}

#[test]
fn an_encrypted_seedless_wallet_gets_a_seed() {
    let clear = {
        let mut wallet = filled(seedless());
        let passphrase = Passphrase::from_slice(b"seed pass");
        let options = WalletAccountCreationOptions::Default;
        wallet.upgrade_to_hd(PHRASE, MnemonicCompat::DashCore, passphrase, options).unwrap();
        wallet
    };
    for state in [LockState::Locked, LockState::Unlocked] {
        let mut wallet = encrypted(filled(seedless()));
        if state == LockState::Unlocked {
            let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        }
        let before = wallet.to_parts().unwrap();
        upgrade(&mut wallet, PASS, PHRASE, &POLICY).unwrap();
        assert_eq!(wallet.lock_state(), LockState::Locked);
        assert_eq!((wallet.wallet_id, wallet.compute_wallet_id()), (ID, ID));
        let after = wallet.to_parts().unwrap();
        for (old, new) in before.entries.iter().zip(&after.entries) {
            assert!(match (&old.secret, &new.secret) {
                (EntrySecret::Sealed(old), EntrySecret::Sealed(new)) => old == new,
                (EntrySecret::None, EntrySecret::None) => true,
                _ => false,
            });
        }

        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
        assert_eq!(format!("{:?}", stored.accounts), format!("{:?}", clear.accounts));
        assert_eq!(first_key(&stored).unwrap(), first_key(&clear).unwrap());
        let secret = stored.imported_signing_key(&script(0xC1), SecretUse::General).unwrap();
        assert_eq!(secret.map(|s| *s), Some([0xC1; 32]));
        assert!(matches!(upgrade(&mut stored, PASS, "", &POLICY), Err(UpgradeError::AlreadyHd)));
    }
}

#[test]
fn an_unlocked_seedless_wallet_gets_any_root_key() {
    let options = || WalletAccountCreationOptions::Default;
    for (kind, given) in every_kind() {
        let bare = || {
            let mut bare = given.clone();
            bare.accounts = AccountCollection::new();
            bare
        };
        let mut wallet = unlocked(filled(seedless()));
        if kind == SecretKind::Seedless {
            let refused = wallet.upgrade_to_hd_unlocked(bare(), options());
            let no_key = UpgradeError::Crypto(CryptoError::NoPrivateKeys);
            assert_eq!(refused.unwrap_err().to_string(), no_key.to_string());
            continue;
        }
        // One that is undone, together with a key that came after it.
        let before = wallet.clone();
        let old = wallet.upgrade_to_hd_unlocked(bare(), options()).unwrap();
        wallet.import_private_key(&key(0xD1), None, ImportBirth::Genesis).unwrap();
        assert!(wallet.remove_imported(&script(0xD1)).unwrap());
        wallet.take_back_root(old).unwrap();
        assert_eq!(bytes(&wallet), bytes(&before));
        assert_eq!(wallet.lock_state(), LockState::Unlocked);
        assert!(matches!(wallet.wallet_type_for(SecretUse::General), Ok(WalletType::Seedless)));
        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        let _ = unlock(&mut stored, UnlockMode::Full).unwrap();

        let _ = wallet.upgrade_to_hd_unlocked(bare(), options()).unwrap();
        let clear = filled(bare());
        let check = |wallet: &Wallet| {
            assert_eq!((wallet.wallet_id, wallet.compute_wallet_id()), (ID, ID));
            assert_eq!(wallet.accounts.count(), given.accounts.count(), "{kind:?}");
            assert_eq!(
                wallet.root_key_for(SecretUse::General),
                clear.root_key_for(SecretUse::General)
            );
            assert_eq!(wallet.seed_for(SecretUse::Export), clear.seed_for(SecretUse::Export));
            assert_eq!(first_key(wallet).unwrap(), first_key(&clear).unwrap());
            let secret = wallet.imported_signing_key(&script(0xC1), SecretUse::General).unwrap();
            assert_eq!(secret.map(|s| *s), Some([0xC1; 32]));
            assert!(wallet.wrong_keys().unwrap().is_empty());
        };
        assert_eq!(wallet.lock_state(), LockState::Unlocked);
        check(&wallet);
        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
        check(&stored);
        let again = stored.upgrade_to_hd_unlocked(bare(), options());
        assert!(matches!(again, Err(UpgradeError::AlreadyHd)));
    }

    for (mut wallet, refusal) in
        [(seedless(), CryptoError::NotEncrypted), (encrypted(seedless()), CryptoError::Locked)]
    {
        let before = bytes(&wallet);
        let mut new = hd();
        new.accounts = AccountCollection::new();
        let refused = wallet.upgrade_to_hd_unlocked(new, options());
        assert_eq!(refused.unwrap_err().to_string(), refusal.to_string());
        assert_eq!(bytes(&wallet), before);
    }
    let mut wallet = unlocked(seedless());
    let with_accounts = wallet.upgrade_to_hd_unlocked(hd(), options());
    assert!(matches!(with_accounts, Err(UpgradeError::HasAccounts)));
}

/// A wallet that is unlocked for mixing only makes the keys of its pool, and takes no others.
#[test]
fn pool_keys_of_a_wallet_that_mixes() {
    let item = |byte| [(key(byte), None, ImportBirth::Genesis)];
    for state in [LockState::Locked, LockState::UnlockedMixingOnly, LockState::Unlocked] {
        let mut wallet = in_state(state);
        let before = bytes(&wallet);
        if state == LockState::Locked {
            let refused = wallet.import_pool_keys(item(0xD1));
            assert_eq!(refused, Err(ImportError::Locked(CryptoError::Locked)));
            assert_eq!(bytes(&wallet), before);
            continue;
        }
        wallet.import_pool_keys(item(0xD1)).unwrap();
        wallet.import_pool_keys(item(0xD2)).unwrap();
        assert!(wallet.remove_pool_key(&script(0xD2)).unwrap());
        assert_eq!(wallet.lock_state(), state);
        let mut stored = Wallet::from_bytes(&bytes(&wallet)).unwrap();
        let _ = unlock(&mut stored, UnlockMode::Full).unwrap();
        let secret = |byte| stored.imported_signing_key(&script(byte), SecretUse::General);
        assert_eq!(secret(0xD1).unwrap().map(|s| *s), Some([0xD1; 32]));
        assert_eq!(secret(0xD2).unwrap(), None);
    }
}

/// Core checks what it can before it locks the wallet, and the phrase last.
#[test]
fn a_failed_upgrade_changes_nothing_stored() {
    use LockState::{Locked, Unencrypted, Unlocked};
    use UpgradeError::{AlreadyHd, Crypto, HasAccounts, Mnemonic, PrivateKeysDisabled};

    let blank = || unlocked(filled(seedless()));
    let with_contact = || {
        let mut wallet = blank();
        wallet.add_account(contact(0), Some(foreign_xpub())).unwrap();
        wallet
    };
    let tight = small(TEST);
    let wide = || {
        let mut wallet = filled(seedless());
        let params = KdfParams {
            t: 3,
            ..TEST
        };
        wallet.encrypt(PASS, params, &POLICY).unwrap();
        let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        wallet
    };
    type Expected = fn(&UpgradeError) -> bool;
    type Case<'a> = (Wallet, &'a [u8], &'a str, &'a KdfPolicy, Expected, LockState);
    let cases: [Case; 9] = [
        (unlocked(hd()), b"", "bad", &POLICY, |e| matches!(e, AlreadyHd), Unlocked),
        (
            hd().to_watch_only(),
            b"",
            "bad",
            &POLICY,
            |e| matches!(e, PrivateKeysDisabled),
            Unencrypted,
        ),
        (
            seedless(),
            b"",
            "bad",
            &POLICY,
            |e| matches!(e, Crypto(CryptoError::NotEncrypted)),
            Unencrypted,
        ),
        (
            with_contact(),
            b"",
            "bad",
            &POLICY,
            |e| matches!(e, Crypto(CryptoError::EmptyPassphrase)),
            Unlocked,
        ),
        (with_contact(), PASS, "bad", &POLICY, |e| matches!(e, HasAccounts), Unlocked),
        (
            blank(),
            NEW_PASS,
            "bad",
            &POLICY,
            |e| matches!(e, Crypto(CryptoError::IncorrectPassphrase)),
            Locked,
        ),
        (blank(), PASS, "bad", &POLICY, |e| matches!(e, Mnemonic(_)), Locked),
        (
            wide(),
            PASS,
            PHRASE,
            &tight,
            |e| matches!(e, Crypto(CryptoError::KdfOverBudget { .. })),
            Locked,
        ),
        (blank(), PASS, PHRASE, &POLICY, |e| matches!(e, Crypto(CryptoError::Rng)), Locked),
    ];
    let last = cases.len() - 1;
    for (i, (mut wallet, passphrase, phrase, policy, expected, state)) in
        cases.into_iter().enumerate()
    {
        let before = bytes(&wallet);
        let draws = if i == last {
            0
        } else {
            usize::MAX
        };
        let error = with_random_draws(draws, || upgrade(&mut wallet, passphrase, phrase, policy))
            .unwrap_err();
        assert!(expected(&error), "case {i}: {error:?}");
        assert_eq!((wallet.lock_state(), bytes(&wallet)), (state, before), "case {i}");
    }

    // Without the wallet's passphrase, Core asks for that first.
    for mut wallet in [blank(), encrypted(hd())] {
        let refused = wallet.upgrade_to_hd(
            PHRASE,
            MnemonicCompat::Bip39,
            Passphrase::new(Vec::new()),
            WalletAccountCreationOptions::Default,
        );
        assert!(matches!(refused, Err(Crypto(CryptoError::EmptyPassphrase))));
    }

    // An edited file does not get a seed, which would make the edit good.
    let mut parts = encrypted(filled(seedless())).to_parts().unwrap();
    parts.entries.retain(|entry| entry.script != script(0xC1));
    let mut edited = Wallet::from_parts(parts).unwrap();
    let before = bytes(&edited);
    let refused = upgrade(&mut edited, PASS, PHRASE, &POLICY);
    let keys = CryptoError::Tampered(TamperKind::ImportedKeys);
    assert!(matches!(refused, Err(Crypto(error)) if error == keys));
    assert_eq!(bytes(&edited), before);
}

#[test]
fn application_records_open_in_their_wallet_only() {
    let mut wallet = unlocked(hd());
    let record = wallet.seal_record(200, [3; 32], b"channel secret").unwrap();
    assert_eq!((record.kind(), record.id()), (RecordKind::Application(200), &[3; 32]));
    let stored = SealedRecord::decode(record.as_bytes()).unwrap();
    wallet.change_passphrase(PASS, NEW_PASS, TEST, &POLICY).unwrap();
    assert_eq!(**wallet.open_record(&stored, SecretUse::General).unwrap(), *b"channel secret");
    wallet.lock_to_mixing_only();
    assert!(wallet.open_record(&stored, SecretUse::CoinJoin).is_ok());
    assert_eq!(wallet.open_record(&stored, SecretUse::General), Err(CryptoError::MixingOnly));
    assert_eq!(wallet.seal_record(200, ID, b""), Err(CryptoError::MixingOnly));

    let other = unlocked(from_phrase(b"other", MnemonicCompat::Bip39));
    assert_eq!(other.open_record(&stored, SecretUse::General), Err(CryptoError::Corrupt));
    for kind in [0, 1, 2, 127] {
        assert_eq!(other.seal_record(kind, ID, b""), Err(CryptoError::UnsupportedFormat));
    }
    let own = &other.encrypted().unwrap().secret;
    assert_eq!(other.open_record(own, SecretUse::General), Err(CryptoError::UnsupportedFormat));
    let clear = hd();
    assert_eq!(clear.seal_record(200, ID, b""), Err(CryptoError::NotEncrypted));
    assert_eq!(clear.open_record(&stored, SecretUse::General), Err(CryptoError::NotEncrypted));
}

/// How the cost of an unlock, a save and an import grows with the imported keys. The key
/// derivation is the cheap test one, so the figures are what the keys add to it.
#[test]
#[ignore = "a measurement; run with --release -- --ignored --nocapture"]
fn cost_with_fifty_thousand_imported_keys() {
    use std::time::Instant;
    let numbered = |i: u32| {
        let mut secret = [1; 32];
        secret[..4].copy_from_slice(&i.to_be_bytes());
        PrivateKey::from_byte_array(&secret, NET).unwrap()
    };
    let time = |what: &str, run: &mut dyn FnMut()| {
        let start = Instant::now();
        run();
        println!("{what}: {:?}", start.elapsed());
    };
    for count in [500, 50_000] {
        println!("== {count} keys");
        let mut wallet = hd();
        let keys: Vec<_> = (1..=count).map(|i| (numbered(i), None, ImportBirth::Genesis)).collect();
        time("import, unencrypted", &mut || {
            wallet.import_private_keys(keys.clone()).unwrap();
        });
        time("encrypt", &mut || wallet.encrypt(PASS, TEST, &POLICY).unwrap());
        time("unlock", &mut || {
            let _ = unlock(&mut wallet, UnlockMode::Full).unwrap();
        });
        time("sign key lookup", &mut || {
            let script = ScriptBuf::new_p2pkh(&keys[7].0.public_key().pubkey_hash());
            let secret = wallet.imported_signing_key(&script, SecretUse::General).unwrap();
            assert!(secret.is_some());
        });
        time("import one more, unlocked", &mut || {
            wallet.import_private_key(&numbered(count + 1), None, ImportBirth::Genesis).unwrap();
        });
        let mut stored = Vec::new();
        time("save", &mut || stored = bytes(&wallet));
        println!("file: {} bytes", stored.len());
        time("load", &mut || {
            Wallet::from_bytes(&stored).unwrap();
        });
    }
}
