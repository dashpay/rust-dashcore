//! Checks that a wallet's keys belong together.

use super::account_check::wrong_accounts;
use super::root_extended_keys::RootExtendedPrivKey;
use super::Wallet;
use crate::account::AccountType;
use crate::crypto::{CryptoError, SecretUse};
use dashcore::ScriptBuf;

/// A stored key or ID that does not fit the wallet's secrets. [`Wallet::wrong_keys`]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrongKey {
    /// The root key is not the one of the phrase or the seed.
    Root,
    /// The wallet ID is not the one of the root key.
    WalletId,
    /// The account has another type or network than its place, or not the key that the wallet
    /// derives there. A caller may have put another wallet's account in this place, or the file is
    /// from before the path of such accounts changed: that of CoinJoin accounts (#804) and of
    /// DashPay receiving accounts with an index (#813). Such an account gives addresses of the old
    /// path, which the wallet does not sign for. Remove it and add it again, and move what the
    /// old path has with keys derived there.
    Account(AccountType),
    /// The secret key imported under this script does not open, or belongs to another public key.
    Imported(ScriptBuf),
}

impl Wallet {
    /// Derives and opens every key and names each that does not belong to the wallet: after
    /// loading, or after the first unlock, this tells a damaged file. An empty list is good. An
    /// account in the list need not be damage: [`WrongKey::Account`].
    ///
    /// Loading doesn't do this. It takes the time of deriving every account, and only the caller
    /// knows which accounts it has given to the wallet: such an account in a place of the
    /// wallet's own is in the list too.
    ///
    /// What the wallet cannot derive isn't judged: the keys of contacts, every account's key when
    /// there is no root key, BLS and Ed25519 keys when there is no seed, and the ID that a wallet
    /// kept through [`upgrade_to_hd`](Self::upgrade_to_hd). A wallet ID without the network, as
    /// older versions made it, is right.
    ///
    /// # Errors
    /// `Locked` or `MixingOnly` unless an encrypted wallet is fully unlocked; `Corrupt` when the
    /// phrase's BIP39 passphrase is no longer text.
    pub fn wrong_keys(&self) -> Result<Vec<WrongKey>, CryptoError> {
        self.require(SecretUse::General)?;
        let root = self.wallet_type.root_key().ok();
        let seed = self.wallet_type.seed(SecretUse::General)?;
        let mut wrong = Vec::new();
        if let (Some(root), Some(seed)) = (root, &seed) {
            let own = RootExtendedPrivKey::new_master(&seed[..]).ok();
            if own.map(|own| own.to_root_extended_pub_key())
                != Some(root.to_root_extended_pub_key())
            {
                wrong.push(WrongKey::Root);
            }
        }
        if let Some(root) = root.filter(|_| !self.keeps_id()) {
            let root = root.to_root_extended_pub_key();
            let is_own = |network| {
                Self::compute_wallet_id_from_root_extended_pub_key(&root, network) == self.wallet_id
            };
            if !is_own(Some(self.network)) && !is_own(None) {
                wrong.push(WrongKey::WalletId);
            }
        }
        let accounts = wrong_accounts(&self.accounts, self.network, root, seed.as_deref());
        wrong.extend(accounts.into_iter().map(WrongKey::Account));
        for entry in self.imported.entries().filter(|entry| entry.is_spendable()) {
            let script = &entry.script_pubkey;
            if self.imported_signing_key(script, SecretUse::General).is_err() {
                wrong.push(WrongKey::Imported(script.clone()));
            }
        }
        Ok(wrong)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{AccountCollection, StandardAccountType};
    use crate::bip32::{ChainCode, ChildIndex, DerivationPath, ExtendedPubKey};
    use crate::crypto::SealedRecord;
    use crate::mnemonic::MnemonicCompat;
    use crate::wallet::file::EntrySecret;
    use crate::wallet::imported::ImportBirth;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::wallet::WalletType;
    use crate::{Network, Passphrase, Seed};
    use dashcore::PrivateKey;

    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const NET: Network = Network::Testnet;

    fn from_phrase(passphrase: &[u8], compat: MnemonicCompat) -> Wallet {
        let options = WalletAccountCreationOptions::Default;
        Wallet::from_phrase(PHRASE, Passphrase::from_slice(passphrase), compat, NET, options)
            .unwrap()
    }

    fn hd() -> Wallet {
        from_phrase(b"", MnemonicCompat::Bip39)
    }

    fn key(byte: u8) -> PrivateKey {
        PrivateKey::from_byte_array(&[byte; 32], NET).unwrap()
    }

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2pkh(&key(byte).public_key().pubkey_hash())
    }

    fn filled(mut wallet: Wallet) -> Wallet {
        wallet.import_private_key(&key(1), None, ImportBirth::Genesis).unwrap();
        wallet.import_private_key(&key(2), None, ImportBirth::Genesis).unwrap();
        wallet.import_public_key(key(3).public_key(), None, ImportBirth::Genesis);
        wallet
    }

    fn standard(index: u32) -> AccountType {
        AccountType::Standard {
            index: ChildIndex::new_const(index),
            standard_account_type: StandardAccountType::BIP44Account,
        }
    }

    fn seed_wallet() -> Wallet {
        Wallet::from_seed(Seed::new([9; 64]), NET, WalletAccountCreationOptions::Default).unwrap()
    }

    fn root_mut(wallet: &mut Wallet) -> &mut RootExtendedPrivKey {
        match &mut wallet.wallet_type {
            WalletType::Mnemonic {
                root_extended_private_key: root,
                ..
            }
            | WalletType::MnemonicWithPassphrase {
                root_extended_private_key: root,
                ..
            }
            | WalletType::Seed {
                root_extended_private_key: root,
                ..
            }
            | WalletType::ExtendedPrivKey(root) => root,
            _ => panic!("no root key"),
        }
    }

    /// Loads what the wallet saves, so that every case is one that a file can hold.
    fn wrong(wallet: &Wallet) -> Vec<WrongKey> {
        Wallet::from_bytes(&wallet.to_bytes().unwrap()).unwrap().wrong_keys().unwrap()
    }

    fn changed(chain_code: &ChainCode) -> ChainCode {
        let mut bytes: [u8; 32] = chain_code[..].try_into().unwrap();
        bytes[7] ^= 1;
        ChainCode::from(bytes)
    }

    fn change_account(wallet: &mut Wallet) {
        let account = wallet.accounts.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap();
        account.account_xpub.chain_code = changed(&account.account_xpub.chain_code);
    }

    /// The saved wallet with damaged secrets of these imported keys.
    fn damage_key(wallet: &Wallet, keys: &[u8]) -> Wallet {
        let mut parts = wallet.to_parts().unwrap();
        for &byte in keys {
            let entry = parts.entries.iter_mut().find(|e| e.script == script(byte)).unwrap();
            match &mut entry.secret {
                EntrySecret::None => panic!("not a secret key"),
                EntrySecret::Plain(secret) => secret[31] ^= 1,
                EntrySecret::Sealed(record) => {
                    let mut bytes = record.as_bytes().to_vec();
                    *bytes.last_mut().unwrap() ^= 1;
                    *record = SealedRecord::decode(&bytes).unwrap();
                }
            }
        }
        Wallet::from_parts(parts).unwrap()
    }

    #[test]
    fn good_wallets_have_no_wrong_keys() {
        let root = hd().root_extended_priv_key().unwrap().to_extended_priv_key(NET);
        let defaults = || WalletAccountCreationOptions::Default;
        let id = [0x5A; 32];
        for wallet in [
            hd(),
            from_phrase(b"TREZOR", MnemonicCompat::Bip39),
            from_phrase(b"\xFF\0", MnemonicCompat::DashCore),
            seed_wallet(),
            Wallet::from_extended_key(root, defaults()).unwrap(),
            Wallet::new_seedless_with_id(NET, id),
        ] {
            assert_eq!(wrong(&filled(wallet)), []);
        }
        let mut upgraded = Wallet::new_seedless_with_id(NET, id);
        upgraded
            .upgrade_to_hd(PHRASE, MnemonicCompat::Bip39, Passphrase::from_slice(b""), defaults())
            .unwrap();
        assert_eq!(wrong(&upgraded), []);
        let accounts = hd().accounts.clone();
        assert_eq!(wrong(&Wallet::new_watch_only(NET, id, accounts.clone())), []);
        assert_eq!(wrong(&Wallet::new_external_signable(NET, id, accounts)), []);
    }

    #[test]
    fn each_changed_key_is_named() {
        for wallet in [hd(), from_phrase(b"TREZOR", MnemonicCompat::Bip39), seed_wallet()] {
            let mut wallet = filled(wallet);
            let root = root_mut(&mut wallet);
            root.root_chain_code = changed(&root.root_chain_code);
            let wrong = wrong(&wallet);
            assert_eq!(wrong[..2], [WrongKey::Root, WrongKey::WalletId]);
            assert!(wrong.contains(&WrongKey::Account(standard(0))));
        }

        let mut wallet = filled(hd());
        change_account(&mut wallet);
        assert_eq!(
            wrong(&damage_key(&wallet, &[2])),
            [WrongKey::Account(standard(0)), WrongKey::Imported(script(2))]
        );
        let coinjoin = AccountType::CoinJoin {
            index: ChildIndex::ZERO,
        };
        let account = wallet.accounts.coinjoin_accounts.get_mut(&ChildIndex::ZERO).unwrap();
        account.account_xpub.chain_code = changed(&account.account_xpub.chain_code);
        let mut expected = vec![WrongKey::Account(standard(0)), WrongKey::Account(coinjoin)];
        #[cfg(feature = "bls")]
        {
            let account = wallet.accounts.provider_operator_keys.as_mut().unwrap();
            account.bls_public_key.chain_code = changed(&account.bls_public_key.chain_code);
            expected.push(WrongKey::Account(AccountType::ProviderOperatorKeys));
        }
        #[cfg(feature = "eddsa")]
        {
            let account = wallet.accounts.provider_platform_keys.as_mut().unwrap();
            account.ed25519_public_key.chain_code = changed(&account.ed25519_public_key.chain_code);
            expected.push(WrongKey::Account(AccountType::ProviderPlatformKeys));
        }
        let mut wrong = wrong(&damage_key(&wallet, &[1, 2]));
        let imported = wrong.split_off(expected.len());
        assert_eq!(wrong, expected);
        assert_eq!(imported.len(), 2);
        assert!([1, 2].iter().all(|&byte| imported.contains(&WrongKey::Imported(script(byte)))));
    }

    #[test]
    fn an_account_at_an_older_path_is_named() {
        let mut wallet = hd();
        let master = wallet.root_extended_priv_key().unwrap().to_extended_priv_key(NET);
        let old = master.derive_priv(&"m/9'/1'/0'".parse::<DerivationPath>().unwrap()).unwrap();
        let account = wallet.accounts.coinjoin_accounts.get_mut(&ChildIndex::ZERO).unwrap();
        account.account_xpub = ExtendedPubKey::from_priv(&old);
        let named = AccountType::CoinJoin {
            index: ChildIndex::ZERO,
        };
        assert_eq!(wrong(&wallet), [WrongKey::Account(named)]);
    }

    #[test]
    fn an_id_without_the_network_is_right() {
        let mut wallet = hd();
        let root = root_mut(&mut wallet).to_root_extended_pub_key();
        wallet.wallet_id = Wallet::compute_wallet_id_from_root_extended_pub_key(&root, None);
        assert_eq!(wrong(&wallet), []);
        wallet.wallet_id[31] ^= 1;
        assert_eq!(wrong(&wallet), [WrongKey::WalletId]);
    }

    #[test]
    fn a_given_account_is_named_only_in_a_place_of_its_own() {
        let foreign = from_phrase(b"other", MnemonicCompat::Bip39);
        let foreign = foreign.accounts.standard_bip44_accounts[&ChildIndex::ZERO].account_xpub;
        let mut wallet = hd();
        wallet.add_account(standard(5), Some(foreign)).unwrap();
        let contact = AccountType::DashpayExternalAccount {
            index: ChildIndex::ZERO,
            user_identity_id: [1; 32],
            friend_identity_id: [2; 32],
        };
        wallet.add_account(contact, Some(foreign)).unwrap();
        assert_eq!(wrong(&wallet), [WrongKey::Account(standard(5))]);

        let mut watching = Wallet::new_watch_only(NET, [1; 32], AccountCollection::default());
        watching.add_account(standard(0), Some(foreign)).unwrap();
        assert_eq!(wrong(&watching), []);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn an_encrypted_wallet_is_checked_when_unlocked() {
        use crate::crypto::{KdfParams, KdfPolicy, UnlockMode};
        let policy = KdfPolicy::allow_weak_for_tests();
        let mut wallet = filled(hd());
        wallet.encrypt(b"pass", KdfParams::TEST, &policy).unwrap();
        assert_eq!(wallet.wrong_keys(), Err(CryptoError::Locked));
        let _ = wallet.unlock(b"pass", UnlockMode::MixingOnly, &policy).unwrap();
        assert_eq!(wallet.wrong_keys(), Err(CryptoError::MixingOnly));
        let _ = wallet.unlock(b"pass", UnlockMode::Full, &policy).unwrap();
        assert_eq!(wallet.wrong_keys(), Ok(vec![]));

        let mut wallet = damage_key(&wallet, &[2]);
        let _ = wallet.unlock(b"pass", UnlockMode::Full, &policy).unwrap();
        assert_eq!(wallet.wrong_keys(), Ok(vec![WrongKey::Imported(script(2))]));
        change_account(&mut wallet);
        assert_eq!(
            wallet.wrong_keys().unwrap(),
            [WrongKey::Account(standard(0)), WrongKey::Imported(script(2))]
        );
    }
}
