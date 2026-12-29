//! `WalletManager` entry points that take wallet secrets beyond a plain BIP39 phrase.

use crate::{WalletError, WalletId, WalletManager};
use dashcore::address::Payload;
use dashcore::ecdsa::EcdsaSecretKey;
use dashcore::prelude::CoreBlockHeight;
use dashcore::PublicKey;
use key_wallet::crypto::{CryptoError, SecretUse};
use key_wallet::message::{self, SignMessageError};
use key_wallet::mnemonic::{MnemonicCompat, WalletMnemonic};
use key_wallet::wallet::imported::ImportedEntry;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::{Address, Passphrase, Wallet};

impl<T: WalletInfoInterface + Send + Sync + 'static> WalletManager<T> {
    /// Create a wallet from `phrase` and a BIP39 `passphrase` under `compat` and add
    /// it to the manager. Returns the wallet ID.
    ///
    /// [`MnemonicCompat::DashCore`] accepts and hashes the phrase exactly as Dash
    /// Core does; [`MnemonicCompat::Bip39`] with an empty passphrase gives the same
    /// wallet as [`WalletManager::create_wallet_from_mnemonic`].
    ///
    /// # Errors
    /// `InvalidMnemonic` when the phrase is refused (the message names a position or
    /// count, never a word), `WalletCreation` when the wallet cannot be built (for
    /// example a BIP39 phrase with a passphrase that is not UTF-8), `WalletExists`
    /// when the manager already holds it.
    pub fn create_wallet_from_mnemonic_with_passphrase(
        &mut self,
        phrase: &str,
        passphrase: Passphrase,
        compat: MnemonicCompat,
        birth_height: CoreBlockHeight,
        account_creation_options: WalletAccountCreationOptions,
    ) -> Result<WalletId, WalletError> {
        let mnemonic = WalletMnemonic::parse(phrase, compat)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let wallet = Wallet::from_mnemonic_with_passphrase(
            mnemonic,
            passphrase,
            self.network,
            account_creation_options,
        )
        .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        let wallet_id = wallet.compute_wallet_id();
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }
        let managed_info = T::from_wallet(&wallet, birth_height);
        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Core's `signmessage`: signs `message` with the wallet's key for `address` and returns
    /// the base64 signature, which [`verify_message`](message::verify_message) and dashd's
    /// `verifymessage` accept.
    ///
    /// `address` must be one the wallet has generated, or that of an imported key. A generated
    /// address is looked up in the address pools, and the key derived for it must hash to it.
    /// An address of a DashPay contact is `KeyNotAvailable`, also when the contact is another
    /// identity of this wallet, unless its key was imported.
    ///
    /// # Errors
    /// In Core's order: `Locked` unless the wallet's secrets may sign messages, `InvalidAddress`
    /// for another network's address, `AddressNoKey` for one that is not P2PKH, and
    /// `KeyNotAvailable` when the wallet does not hold its key. `WalletNotFound` comes first.
    pub fn sign_message(
        &self,
        wallet_id: &WalletId,
        address: &Address,
        message: &[u8],
    ) -> Result<String, SignMessageError> {
        let (Some(wallet), Some(info)) =
            (self.wallets.get(wallet_id), self.wallet_infos.get(wallet_id))
        else {
            return Err(SignMessageError::WalletNotFound);
        };
        wallet.require(SecretUse::MessageSign)?;
        if !address.as_unchecked().is_valid_for_network(self.network) {
            return Err(SignMessageError::InvalidAddress);
        }
        let Payload::PubkeyHash(signer) = address.payload() else {
            return Err(SignMessageError::AddressNoKey);
        };
        let derived = info
            .accounts()
            .all_accounts()
            .into_iter()
            .filter(|account| !account.managed_account_type().is_contact_owned())
            .filter_map(|account| account.get_address_info(address))
            .filter_map(|info| wallet.derive_private_key(&info.path).ok())
            .find(|key| PublicKey::new(key.public_key()).pubkey_hash() == *signer);
        if let Some(key) = derived {
            return Ok(message::sign_message(&key, true, message));
        }

        let script = address.script_pubkey();
        let pubkey = wallet.imported().get(&script).and_then(ImportedEntry::pubkey);
        let secret = wallet.imported_signing_key(&script, SecretUse::MessageSign)?;
        let (Some(pubkey), Some(secret)) = (pubkey, secret) else {
            return Err(SignMessageError::KeyNotAvailable);
        };
        let key = EcdsaSecretKey::from_bytes(&secret).map_err(|_| CryptoError::Corrupt)?;
        Ok(message::sign_message(&key, pubkey.compressed, message))
    }
}

#[cfg(test)]
mod tests {
    use crate::{AccountType, WalletId, WalletManager};
    use dashcore::{PrivateKey, PublicKey};
    use key_wallet::account::{ManagedAccountTrait, StandardAccountType};
    use key_wallet::bip32::{ChildIndex, ExtendedPubKey};
    use key_wallet::crypto::{CryptoError, KdfPolicy, UnlockMode};
    use key_wallet::message::{verify_message, MessageVerificationResult, SignMessageError};
    use key_wallet::mnemonic::MnemonicCompat;
    use key_wallet::wallet::imported::ImportBirth;
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet::wallet::WalletType;
    use key_wallet::{Address, Network, Passphrase, Wallet};

    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn manager() -> WalletManager<ManagedWalletInfo> {
        WalletManager::new(Network::Testnet)
    }

    #[test]
    fn empty_bip39_passphrase_is_the_plain_mnemonic_wallet() {
        let mut plain = manager();
        let plain_id = plain
            .create_wallet_from_mnemonic(PHRASE, 0, WalletAccountCreationOptions::Default)
            .unwrap();
        let mut with = manager();
        let id = with
            .create_wallet_from_mnemonic_with_passphrase(
                PHRASE,
                Passphrase::new(Vec::new()),
                MnemonicCompat::Bip39,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        assert_eq!(id, plain_id);
        assert!(matches!(with.get_wallet(&id).unwrap().wallet_type, WalletType::Mnemonic { .. }));
    }

    #[test]
    fn passphrase_and_compat_give_distinct_wallets() {
        let mut m = manager();
        let trezor = || Passphrase::from_slice(b"TREZOR");
        let bip = m
            .create_wallet_from_mnemonic_with_passphrase(
                PHRASE,
                trezor(),
                MnemonicCompat::Bip39,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        // Same strict phrase and ASCII passphrase: Core's seed is the BIP39 seed.
        let err = m
            .create_wallet_from_mnemonic_with_passphrase(
                PHRASE,
                trezor(),
                MnemonicCompat::DashCore,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap_err();
        assert!(matches!(err, crate::WalletError::WalletExists(id) if id == bip));
        let other = m
            .create_wallet_from_mnemonic_with_passphrase(
                PHRASE,
                Passphrase::from_slice(b"TREZOR\0"),
                MnemonicCompat::DashCore,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        assert_ne!(other, bip);
        assert!(matches!(
            m.get_wallet(&other).unwrap().wallet_type,
            WalletType::MnemonicWithPassphrase { .. }
        ));
    }

    #[test]
    fn errors_name_no_word() {
        let bad = PHRASE.replace("about", "hunter");
        let err = manager()
            .create_wallet_from_mnemonic_with_passphrase(
                &bad,
                Passphrase::new(Vec::new()),
                MnemonicCompat::DashCore,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap_err();
        assert!(matches!(err, crate::WalletError::InvalidMnemonic(_)));
        assert!(!err.to_string().contains("hunter"), "{err}");
    }

    /// A weak-checksum phrase (quirk corpus "12 words, checksum 0010"), which v24.0.3's
    /// `Check` refuses (`bip39.cpp:134-137`).
    const WEAK_CHECKSUM: &str =
        "alter undo step harbor skate color young picture sand chef goat ordinary";

    #[test]
    fn weak_checksum_phrase_is_refused_on_create() {
        for compat in [MnemonicCompat::Bip39, MnemonicCompat::DashCore] {
            let err = manager()
                .create_wallet_from_mnemonic_with_passphrase(
                    WEAK_CHECKSUM,
                    Passphrase::new(Vec::new()),
                    compat,
                    0,
                    WalletAccountCreationOptions::Default,
                )
                .unwrap_err();
            assert!(matches!(err, crate::WalletError::InvalidMnemonic(_)), "{compat:?}: {err}");
        }
    }

    /// The `wallet_layout_v0` Dash Core envelope holds the weak-checksum phrase; importing the
    /// stored wallet opens it. The goldens carry BLS and EdDSA accounts, so this needs `bls` and
    /// `eddsa` as well.
    #[cfg(all(feature = "bincode", feature = "bls", feature = "eddsa"))]
    #[test]
    fn import_opens_a_stored_weak_checksum_wallet() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../key-wallet/tests/data/wallet_layout_v0/mnemonic_with_passphrase_dash_core.envelope.bin"
        );
        let bytes = std::fs::read(path).unwrap();
        let mut m = manager();
        let id = m.import_wallet_from_bytes(&bytes, 0).unwrap();
        match &m.get_wallet(&id).unwrap().wallet_type {
            WalletType::MnemonicWithPassphrase {
                mnemonic,
                ..
            } => match mnemonic {
                key_wallet::mnemonic::WalletMnemonic::DashCore(m) => {
                    assert_eq!(m.phrase().expose(), WEAK_CHECKSUM.as_bytes())
                }
                other => panic!("{:?}", other.compat()),
            },
            _ => panic!("not a Dash Core envelope wallet"),
        }
    }

    #[cfg(feature = "bincode")]
    #[test]
    fn import_reads_the_envelope() {
        let mut m = manager();
        let id = m
            .create_wallet_from_mnemonic_with_passphrase(
                PHRASE,
                Passphrase::from_slice(b"pass"),
                MnemonicCompat::DashCore,
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        let bytes = m.get_wallet(&id).unwrap().to_bytes().unwrap();
        let mut other = manager();
        assert_eq!(other.import_wallet_from_bytes(&bytes, 0).unwrap(), id);
    }

    const MESSAGE: &[u8] = b"This is just a test message";

    fn wallet_of(phrase: &str) -> (WalletManager<ManagedWalletInfo>, WalletId) {
        let mut m = manager();
        let id = m
            .create_wallet_from_mnemonic(phrase, 0, WalletAccountCreationOptions::Default)
            .unwrap();
        (m, id)
    }

    fn addresses(m: &WalletManager<ManagedWalletInfo>, id: &WalletId) -> Vec<Address> {
        let account =
            &m.get_wallet_info(id).unwrap().accounts.standard_bip44_accounts[&ChildIndex::ZERO];
        account.all_addresses()
    }

    #[test]
    fn signs_for_every_generated_bip44_address() {
        let (m, id) = wallet_of(PHRASE);
        let addresses = addresses(&m, &id);
        assert!(addresses.len() > 30, "receive and change pools");
        for address in addresses {
            let signature = m.sign_message(&id, &address, MESSAGE).unwrap();
            let verdict =
                verify_message(&address.to_string(), &signature, MESSAGE, Network::Testnet);
            assert_eq!(verdict, MessageVerificationResult::Ok, "{address}");
        }
    }

    #[test]
    fn signs_for_every_kind_of_account() {
        let (m, id) = wallet_of(PHRASE);
        let accounts = m.get_wallet_info(&id).unwrap().accounts.all_accounts();
        let mut kinds = 0;
        for account in accounts {
            let account_type = account.managed_account_type().to_account_type();
            // BLS and Ed25519 keys have no Core message signature.
            if matches!(
                account_type,
                AccountType::ProviderOperatorKeys | AccountType::ProviderPlatformKeys
            ) {
                continue;
            }
            kinds += 1;
            let address = &account.all_addresses()[0];
            let signature = m.sign_message(&id, address, MESSAGE).unwrap();
            let verdict =
                verify_message(&address.to_string(), &signature, MESSAGE, Network::Testnet);
            assert_eq!(verdict, MessageVerificationResult::Ok, "{account_type}");
        }
        assert!(kinds > 5, "{kinds}");
    }

    #[test]
    fn refuses_addresses_in_cores_order() {
        let (m, id) = wallet_of(PHRASE);
        let own = addresses(&m, &id).remove(0);
        let sign = |address: &Address| m.sign_message(&id, address, MESSAGE);

        assert_eq!(m.sign_message(&[0; 32], &own, MESSAGE), Err(SignMessageError::WalletNotFound));
        let p2sh = |network| Address::p2sh(&own.script_pubkey(), network).unwrap();
        assert_eq!(sign(&p2sh(Network::Mainnet)), Err(SignMessageError::InvalidAddress));
        assert_eq!(sign(&p2sh(Network::Testnet)), Err(SignMessageError::AddressNoKey));
        let mainnet = Address::from_script(&own.script_pubkey(), Network::Mainnet).unwrap();
        assert_eq!(sign(&mainnet), Err(SignMessageError::InvalidAddress));

        let key = dashcore::ecdsa::EcdsaSecretKey::from_bytes(&[7; 32]).unwrap();
        let foreign = Address::p2pkh(&PublicKey::new(key.public_key()), Network::Testnet);
        assert_eq!(sign(&foreign), Err(SignMessageError::KeyNotAvailable));
    }

    /// A wallet of `PHRASE` whose only account is of `account_type`, with `xpub` as its key.
    fn wallet_with(
        account_type: AccountType,
        xpub: Option<ExtendedPubKey>,
    ) -> (WalletManager<ManagedWalletInfo>, WalletId, Vec<Address>) {
        let mut wallet = bare_wallet(PHRASE);
        wallet.add_account(account_type, xpub).unwrap();
        let info = ManagedWalletInfo::from_wallet(&wallet, 0);
        let mut m = manager();
        let id = m.insert_wallet(wallet, info).unwrap();
        let accounts = m.get_wallet_info(&id).unwrap().accounts.all_accounts();
        let addresses: Vec<_> = accounts.into_iter().flat_map(|a| a.all_addresses()).collect();
        assert!(!addresses.is_empty());
        (m, id, addresses)
    }

    fn bare_wallet(phrase: &str) -> Wallet {
        let passphrase = Passphrase::new(Vec::new());
        let options = WalletAccountCreationOptions::None;
        Wallet::from_phrase(phrase, passphrase, MnemonicCompat::Bip39, Network::Testnet, options)
            .unwrap()
    }

    fn xpub_of(phrase: &str, account_type: AccountType) -> ExtendedPubKey {
        let mut wallet = bare_wallet(phrase);
        wallet.add_account(account_type, None).unwrap();
        wallet.all_accounts()[0].extended_public_key()
    }

    const OTHER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    /// Neither for a stranger's key nor for one this wallet could derive.
    #[test]
    fn never_signs_for_a_contacts_address() {
        let contact = AccountType::DashpayExternalAccount {
            index: ChildIndex::ZERO,
            user_identity_id: [1; 32],
            friend_identity_id: [2; 32],
        };
        for xpub in [Some(xpub_of(OTHER_PHRASE, contact)), Some(xpub_of(PHRASE, contact)), None] {
            let (m, id, addresses) = wallet_with(contact, xpub);
            for address in addresses {
                let refused = m.sign_message(&id, &address, MESSAGE);
                assert_eq!(refused, Err(SignMessageError::KeyNotAvailable), "{address}");
            }
        }
    }

    /// Imported keys sign for the address of their own encoding, watched ones for none.
    #[test]
    fn signs_with_imported_keys() {
        let key = |byte, compressed| PrivateKey {
            compressed,
            ..PrivateKey::from_byte_array(&[byte; 32], Network::Testnet).unwrap()
        };
        let address = |key: &PrivateKey| Address::p2pkh(&key.public_key(), Network::Testnet);
        let (hd, id) = wallet_of(PHRASE);
        let seedless = Wallet::new_seedless_with_id(Network::Testnet, [5; 32]);
        for mut wallet in [hd.get_wallet(&id).unwrap().clone(), seedless] {
            let genesis = ImportBirth::Genesis;
            wallet.import_private_key(&key(1, true), None, genesis).unwrap();
            wallet.import_private_key(&key(2, false), None, genesis).unwrap();
            wallet.import_public_key(key(3, true).public_key(), None, genesis);
            wallet.import_address(&address(&key(4, true)), None, genesis).unwrap();
            let info = ManagedWalletInfo::from_wallet(&wallet, 0);
            let mut m = manager();
            let id = m.insert_wallet(wallet, info).unwrap();
            for key in [key(1, true), key(2, false)] {
                let address = address(&key);
                let signature = m.sign_message(&id, &address, MESSAGE).unwrap();
                let verdict =
                    verify_message(&address.to_string(), &signature, MESSAGE, Network::Testnet);
                assert_eq!(verdict, MessageVerificationResult::Ok, "{address}");
            }
            for key in [key(1, false), key(2, true), key(3, true), key(4, true), key(5, true)] {
                let refused = m.sign_message(&id, &address(&key), MESSAGE);
                assert_eq!(refused, Err(SignMessageError::KeyNotAvailable));
            }
        }
    }

    /// An encrypted wallet signs only while fully unlocked, and says so before it looks at the
    /// address, as Core's `EnsureWalletIsUnlocked` comes first.
    #[test]
    fn an_encrypted_wallet_signs_only_while_unlocked() {
        let (mut m, id) = wallet_of(PHRASE);
        let own = addresses(&m, &id).remove(0);
        let imported = PrivateKey::from_byte_array(&[1; 32], Network::Testnet).unwrap();
        let imported_address = Address::p2pkh(&imported.public_key(), Network::Testnet);
        let other_network = Address::from_script(&own.script_pubkey(), Network::Mainnet).unwrap();
        let all = [&own, &imported_address, &other_network];

        let policy = KdfPolicy::allow_weak_for_tests();
        let (wallet, _) = m.get_wallet_mut_and_info_mut(&id).unwrap();
        wallet.import_private_key(&imported, None, ImportBirth::Genesis).unwrap();
        let clear = all.map(|address| m.sign_message(&id, address, MESSAGE));
        assert_eq!(clear[2], Err(SignMessageError::InvalidAddress));

        let (wallet, _) = m.get_wallet_mut_and_info_mut(&id).unwrap();
        wallet.encrypt(b"pass", policy.write_params(), &policy).unwrap();
        let sign = |m: &WalletManager<ManagedWalletInfo>| {
            all.map(|address| m.sign_message(&id, address, MESSAGE))
        };
        let refused =
            |error: fn() -> CryptoError| [(); 3].map(|()| Err(SignMessageError::Locked(error())));
        assert_eq!(sign(&m), refused(|| CryptoError::Locked));
        for (mode, want) in [
            (UnlockMode::MixingOnly, refused(|| CryptoError::MixingOnly)),
            (UnlockMode::Full, clear),
        ] {
            let (wallet, _) = m.get_wallet_mut_and_info_mut(&id).unwrap();
            let _ = wallet.unlock(b"pass", mode, &policy).unwrap();
            assert_eq!(sign(&m), want, "{mode:?}");
        }
        m.get_wallet_mut_and_info_mut(&id).unwrap().0.lock();
        assert_eq!(sign(&m), refused(|| CryptoError::Locked));
    }

    /// An account added by its extended public key: the wallet signs when its own seed derives
    /// that key, as it can spend, and not when it is a stranger's.
    #[test]
    fn an_account_added_by_xpub_signs_only_when_the_wallet_holds_its_keys() {
        let bip44 = AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type: StandardAccountType::BIP44Account,
        };
        let (m, id, addresses) = wallet_with(bip44, Some(xpub_of(PHRASE, bip44)));
        let signature = m.sign_message(&id, &addresses[0], MESSAGE).unwrap();
        let verdict =
            verify_message(&addresses[0].to_string(), &signature, MESSAGE, Network::Testnet);
        assert_eq!(verdict, MessageVerificationResult::Ok);

        let (m, id, addresses) = wallet_with(bip44, Some(xpub_of(OTHER_PHRASE, bip44)));
        let refused = m.sign_message(&id, &addresses[0], MESSAGE);
        assert_eq!(refused, Err(SignMessageError::KeyNotAvailable));
    }

    #[test]
    fn a_watch_only_wallet_signs_nothing() {
        let (m, id) = wallet_of(PHRASE);
        let own = addresses(&m, &id).remove(0);
        let watch = m.get_wallet(&id).unwrap().to_watch_only();
        let info = ManagedWalletInfo::from_wallet(&watch, 0);
        let mut m = manager();
        let id = m.insert_wallet(watch, info).unwrap();
        assert!(addresses(&m, &id).contains(&own));
        assert_eq!(m.sign_message(&id, &own, MESSAGE), Err(SignMessageError::KeyNotAvailable));
    }

    /// What the library logs.
    #[cfg(feature = "bincode")]
    mod logs {
        use std::fmt::Debug;
        use std::sync::{Arc, Mutex};

        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        use key_wallet::bip32::ExtendedPrivKey;
        use key_wallet::crypto::KdfParams;

        use super::*;

        /// Writes every field of every event and span, at every level.
        struct Capture(Mutex<String>);

        impl Capture {
            fn record(&self, name: &str, record: impl FnOnce(&mut dyn Visit)) {
                struct Fields<'a>(&'a mut String);
                impl Visit for Fields<'_> {
                    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
                        self.0.push_str(&format!(" {field}={value:?}"));
                    }
                }
                let mut log = self.0.lock().unwrap();
                log.push_str(name);
                record(&mut Fields(&mut log));
                log.push('\n');
            }
        }

        impl Subscriber for Capture {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, span: &Attributes<'_>) -> Id {
                self.record(span.metadata().name(), |fields| span.record(fields));
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, values: &Record<'_>) {
                self.record("", |fields| values.record(fields));
            }
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                self.record(event.metadata().name(), |fields| event.record(fields));
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        /// A wallet's life, with its errors, at the most detailed log level.
        #[test]
        fn no_secret_is_logged() {
            const PASS: &[u8] = b"correct horse";
            const SEED_PASS: &[u8] = b"battery staple";
            let policy = KdfPolicy::allow_weak_for_tests();
            let capture = Arc::new(Capture(Mutex::new(String::new())));
            let mut secrets = Vec::new();
            let mut words = Vec::new();
            let mut shown = String::new();
            tracing::subscriber::with_default(capture.clone(), || {
                let mut m = manager();
                let mut create = |phrase: &str| {
                    let passphrase = Passphrase::from_slice(SEED_PASS);
                    let options = WalletAccountCreationOptions::Default;
                    let compat = MnemonicCompat::DashCore;
                    m.create_wallet_from_mnemonic_with_passphrase(
                        phrase, passphrase, compat, 0, options,
                    )
                };
                let id = create(PHRASE).unwrap();
                assert!(create(PHRASE).is_err());
                assert!(create("abandon abandon").is_err());
                let address = addresses(&m, &id)[0].clone();
                let key = PrivateKey::from_byte_array(&[0xC1; 32], Network::Testnet).unwrap();

                let (wallet, _) = m.get_wallet_mut_and_info_mut(&id).unwrap();
                let seed = wallet.wallet_seed_bytes().unwrap();
                secrets.push(seed[..32].to_vec());
                let master = ExtendedPrivKey::new_master(Network::Testnet, &seed[..]).unwrap();
                secrets.push(master.private_key.to_bytes().to_vec());
                words.extend([master.to_string(), key.to_wif()]);
                wallet.import_private_key(&key, None, ImportBirth::Genesis).unwrap();
                wallet.encrypt(PASS, KdfParams::TEST, &policy).unwrap();
                assert!(wallet.unlock(b"wrong pass", UnlockMode::Full, &policy).is_err());
                let _ = wallet.unlock(PASS, UnlockMode::Full, &policy).unwrap();
                wallet.change_passphrase(PASS, b"new pass", KdfParams::TEST, &policy).unwrap();
                drop(wallet.recover_secrets(b"new pass", &policy, &[]).unwrap());
                let stored = wallet.to_bytes().unwrap();
                m.sign_message(&id, &address, MESSAGE).unwrap();
                shown = format!("{:?}", m.get_wallet(&id));
                let mut other = manager();
                other.import_wallet_from_bytes(&stored, 0).unwrap();
                assert!(other.import_wallet_from_bytes(&stored[..40], 0).is_err());
                assert!(other.sign_message(&id, &address, MESSAGE).is_err());
                tracing::trace!(marker = 7, "the capture works");
            });
            let log = capture.0.lock().unwrap();
            assert!(log.contains("marker=7") && log.contains("the capture works"));
            let log = format!("{log}{shown}");
            words.push("abandon".to_string());
            for word in ["correct horse", "battery staple", "wrong pass", "new pass"] {
                words.push(word.to_string());
                secrets.push(word.as_bytes().to_vec());
            }
            secrets.push(vec![0xC1; 32]);
            for secret in secrets {
                words.push(secret.iter().map(|b| format!("{b:02x}")).collect());
                words.push(format!("{secret:?}").trim_matches(['[', ']']).to_string());
            }
            let log = log.to_lowercase();
            for word in words {
                assert!(!log.contains(&word.to_lowercase()), "{word}");
            }
        }
    }
}
