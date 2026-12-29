//! Checks that a wallet's accounts are the ones its own secrets derive.
//!
//! An encrypted wallet's accounts are stored in clear, so an edited file could put a
//! stranger's key where the wallet hands out receive addresses. Consumers find an account by
//! its place in [`AccountCollection`], so the place says which key belongs there. The type an
//! account claims to have is file data: it is compared with the place and never used to
//! derive.
//!
//! An account the secrets do not derive was given to the wallet. Its key is not checked here:
//! the wallet's secret names it ([`given_accounts`]).

use dashcore_hashes::{sha256, HashEngine};

use crate::account::account_collection::{DashpayAccountKey, PlatformPaymentAccountKey};
#[cfg(feature = "bls")]
use crate::account::BLSAccount;
#[cfg(feature = "eddsa")]
use crate::account::EdDSAAccount;
use crate::account::{Account, AccountCollection, AccountType, StandardAccountType};
use crate::bip32::ChainCode;
use crate::{
    bip32::{ExtendedPrivKey, ExtendedPubKey},
    wallet::root_extended_keys::RootExtendedPrivKey,
    Network,
};

enum Stored<'a> {
    Ecdsa(&'a Account),
    #[cfg(feature = "bls")]
    Bls(&'a BLSAccount),
    #[cfg(feature = "eddsa")]
    EdDsa(&'a EdDSAAccount),
}

impl Stored<'_> {
    /// Names the account by its place and what decides its keys.
    fn id(&self, place: AccountType) -> [u8; 32] {
        let mut engine = sha256::Hash::engine();
        engine.input(b"key-wallet/ga/v1");
        let place = bincode::encode_to_vec(place, bincode::config::standard())
            .expect("writing an account type to memory cannot fail");
        engine.input(&place);
        let mut key = |public_key: &[u8], chain_code: &ChainCode| {
            engine.input(public_key);
            engine.input(&chain_code[..]);
        };
        match self {
            Stored::Ecdsa(account) => {
                let xpub = &account.account_xpub;
                key(&xpub.public_key.to_compressed()[..], &xpub.chain_code)
            }
            #[cfg(feature = "bls")]
            Stored::Bls(account) => {
                let xpub = &account.bls_public_key;
                key(&xpub.to_bytes(), &xpub.chain_code)
            }
            #[cfg(feature = "eddsa")]
            Stored::EdDsa(account) => {
                let xpub = &account.ed25519_public_key;
                key(xpub.public_key.as_bytes(), &xpub.chain_code)
            }
        }
        sha256::Hash::from_engine(engine).to_byte_array()
    }
}

/// The accounts whose keys the wallet was given and cannot derive, by ID. A contact's is not
/// among them: contacts come and go while the wallet is locked.
pub(super) fn given_accounts(
    accounts: &AccountCollection,
    has_root: bool,
    has_seed: bool,
) -> Vec<[u8; 32]> {
    let given = |place: &AccountType, stored: &Stored<'_>| match stored {
        Stored::Ecdsa(_) => !has_root && !place.is_contact_owned(),
        #[cfg(feature = "bls")]
        Stored::Bls(_) => !has_seed,
        #[cfg(feature = "eddsa")]
        Stored::EdDsa(_) => !has_seed,
    };
    #[cfg(not(any(feature = "bls", feature = "eddsa")))]
    let _ = has_seed;
    places(accounts)
        .into_iter()
        .filter(|(place, stored)| given(place, stored))
        .map(|(place, stored)| stored.id(place))
        .collect()
}

/// [`wrong_accounts`], for a caller who refuses the wallet for the first of them.
#[cfg(feature = "encryption")]
pub(super) fn check_accounts(
    accounts: &AccountCollection,
    network: Network,
    root: Option<&RootExtendedPrivKey>,
    seed: Option<&[u8; 64]>,
) -> Result<(), AccountType> {
    wrong_accounts(accounts, network, root, seed).into_iter().next().map_or(Ok(()), Err)
}

/// Checks every account against its place: its type and network, and its key when the wallet
/// derives that key itself. Returns the types that belong in the places that fail.
///
/// `root` and `seed` are the wallet's own, `None` when it has none; keys that would come from
/// a missing one are [`given_accounts`] and not checked. Nor is a contact's key.
pub(super) fn wrong_accounts(
    accounts: &AccountCollection,
    network: Network,
    root: Option<&RootExtendedPrivKey>,
    seed: Option<&[u8; 64]>,
) -> Vec<AccountType> {
    let master = root.map(|root| root.to_extended_priv_key(network));
    let mut wrong = Vec::new();
    for (place, stored) in places(accounts) {
        let ok = match stored {
            Stored::Ecdsa(account) => {
                (account.account_type, account.network) == (place, network)
                    && (place.is_contact_owned()
                        || master.as_ref().is_none_or(|master| derives(master, place, account)))
            }
            #[cfg(feature = "bls")]
            Stored::Bls(account) => {
                (account.account_type, account.network) == (place, network)
                    && seed.is_none_or(|seed| {
                        BLSAccount::from_seed(None, place, seed, network).is_ok_and(|own| {
                            let (own, key) = (&own.bls_public_key, &account.bls_public_key);
                            own.to_bytes() == key.to_bytes() && own.chain_code == key.chain_code
                        })
                    })
            }
            #[cfg(feature = "eddsa")]
            Stored::EdDsa(account) => {
                (account.account_type, account.network) == (place, network)
                    && seed.is_none_or(|seed| {
                        EdDSAAccount::from_seed(None, place, seed, network).is_ok_and(|own| {
                            let (own, key) = (&own.ed25519_public_key, &account.ed25519_public_key);
                            (own.public_key, own.chain_code) == (key.public_key, key.chain_code)
                        })
                    })
            }
        };
        if !ok {
            wrong.push(place);
        }
    }
    #[cfg(not(any(feature = "bls", feature = "eddsa")))]
    let _ = seed;
    wrong
}

/// Whether `master` derives the account's key at the path of `place`. The key and the chain
/// code decide every address; the rest of an extended key is only a note on where it came from.
fn derives(master: &ExtendedPrivKey, place: AccountType, account: &Account) -> bool {
    master.derive_priv(&place.derivation_path(master.network)).is_ok_and(|key| {
        let (own, key) = (ExtendedPubKey::from_priv(&key), &account.account_xpub);
        (own.public_key, own.chain_code) == (key.public_key, key.chain_code)
    })
}

/// Whether every account is of the type that belongs in its place. Its network can be another one than
/// the wallet's: key-wallet makes such wallets of an extended key.
pub(super) fn are_in_place(accounts: &AccountCollection) -> bool {
    places(accounts).into_iter().all(|(place, stored)| {
        place
            == match stored {
                Stored::Ecdsa(account) => account.account_type,
                #[cfg(feature = "bls")]
                Stored::Bls(account) => account.account_type,
                #[cfg(feature = "eddsa")]
                Stored::EdDsa(account) => account.account_type,
            }
    })
}

/// Every account with the type that belongs in its place.
fn places(accounts: &AccountCollection) -> Vec<(AccountType, Stored<'_>)> {
    // Destructured whole, so that a new kind of account has to be added here.
    let AccountCollection {
        standard_bip44_accounts,
        standard_bip32_accounts,
        coinjoin_accounts,
        identity_registration,
        identity_topup,
        identity_topup_not_bound,
        identity_invitation,
        asset_lock_address_topup,
        asset_lock_shielded_address_topup,
        provider_voting_keys,
        provider_owner_keys,
        #[cfg(feature = "bls")]
        provider_operator_keys,
        #[cfg(feature = "eddsa")]
        provider_platform_keys,
        dashpay_receival_accounts,
        dashpay_external_accounts,
        platform_payment_accounts,
    } = accounts;

    let mut out = Vec::new();
    let standard = |standard_account_type| {
        move |index| AccountType::Standard {
            index,
            standard_account_type,
        }
    };
    let bip44 = standard(StandardAccountType::BIP44Account);
    let bip32 = standard(StandardAccountType::BIP32Account);
    out.extend(standard_bip44_accounts.iter().map(|(&i, a)| (bip44(i), Stored::Ecdsa(a))));
    out.extend(standard_bip32_accounts.iter().map(|(&i, a)| (bip32(i), Stored::Ecdsa(a))));
    out.extend(coinjoin_accounts.iter().map(|(&index, account)| {
        let place = AccountType::CoinJoin {
            index,
        };
        (place, Stored::Ecdsa(account))
    }));
    out.extend(identity_topup.iter().map(|(&registration_index, account)| {
        let place = AccountType::IdentityTopUp {
            registration_index,
        };
        (place, Stored::Ecdsa(account))
    }));
    out.extend(dashpay_receival_accounts.iter().map(|(key, account)| {
        let &DashpayAccountKey {
            index,
            user_identity_id,
            friend_identity_id,
        } = key;
        let place = AccountType::DashpayReceivingFunds {
            index,
            user_identity_id,
            friend_identity_id,
        };
        (place, Stored::Ecdsa(account))
    }));
    out.extend(dashpay_external_accounts.iter().map(|(key, account)| {
        let &DashpayAccountKey {
            index,
            user_identity_id,
            friend_identity_id,
        } = key;
        let place = AccountType::DashpayExternalAccount {
            index,
            user_identity_id,
            friend_identity_id,
        };
        (place, Stored::Ecdsa(account))
    }));
    out.extend(platform_payment_accounts.iter().map(|(key, account)| {
        let &PlatformPaymentAccountKey {
            account: index,
            key_class,
        } = key;
        let place = AccountType::PlatformPayment {
            account: index,
            key_class,
        };
        (place, Stored::Ecdsa(account))
    }));
    for (place, account) in [
        (AccountType::IdentityRegistration, identity_registration),
        (AccountType::IdentityTopUpNotBoundToIdentity, identity_topup_not_bound),
        (AccountType::IdentityInvitation, identity_invitation),
        (AccountType::AssetLockAddressTopUp, asset_lock_address_topup),
        (AccountType::AssetLockShieldedAddressTopUp, asset_lock_shielded_address_topup),
        (AccountType::ProviderVotingKeys, provider_voting_keys),
        (AccountType::ProviderOwnerKeys, provider_owner_keys),
    ] {
        out.extend(account.iter().map(|account| (place, Stored::Ecdsa(account))));
    }
    #[cfg(feature = "bls")]
    out.extend(
        provider_operator_keys.iter().map(|a| (AccountType::ProviderOperatorKeys, Stored::Bls(a))),
    );
    #[cfg(feature = "eddsa")]
    out.extend(
        provider_platform_keys
            .iter()
            .map(|a| (AccountType::ProviderPlatformKeys, Stored::EdDsa(a))),
    );
    out
}

#[cfg(all(test, feature = "bls", feature = "eddsa"))]
mod tests {
    use super::*;
    use crate::bip32::ChildIndex;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::{Seed, Wallet};

    const SEED: [u8; 64] = [3; 64];

    fn contact(index: u32) -> AccountType {
        AccountType::DashpayExternalAccount {
            index: ChildIndex::new_const(index),
            user_identity_id: [1; 32],
            friend_identity_id: [2; 32],
        }
    }

    fn wallet(seed: [u8; 64]) -> Wallet {
        Wallet::from_seed(Seed::new(seed), Network::Testnet, WalletAccountCreationOptions::Default)
            .unwrap()
    }

    /// An account in every place, and two in each that takes several.
    fn full() -> Wallet {
        let mut wallet = wallet(SEED);
        for account_type in [
            AccountType::Standard {
                index: ChildIndex::new_const(7),
                standard_account_type: StandardAccountType::BIP44Account,
            },
            AccountType::Standard {
                index: ChildIndex::new_const(7),
                standard_account_type: StandardAccountType::BIP32Account,
            },
            AccountType::CoinJoin {
                index: ChildIndex::new_const(7),
            },
            top_up(4),
            top_up(5),
            receiving(0),
            receiving(1),
            platform_payment(1),
            platform_payment(3),
        ] {
            if !wallet.accounts.contains_account_type(&account_type) {
                wallet.add_account(account_type, None).unwrap();
            }
        }
        for index in [0, 1] {
            wallet.add_account(contact(index), Some(foreign_xpub())).unwrap();
        }
        wallet
    }

    fn top_up(registration_index: u32) -> AccountType {
        AccountType::IdentityTopUp {
            registration_index: ChildIndex::new_const(registration_index),
        }
    }

    fn receiving(index: u32) -> AccountType {
        AccountType::DashpayReceivingFunds {
            index: ChildIndex::new_const(index),
            user_identity_id: [1; 32],
            friend_identity_id: [2; 32],
        }
    }

    fn platform_payment(account: u32) -> AccountType {
        AccountType::PlatformPayment {
            account: ChildIndex::new_const(account),
            key_class: ChildIndex::new_const(2),
        }
    }

    fn foreign_xpub() -> ExtendedPubKey {
        self::wallet([4; 64]).accounts.standard_bip44_accounts[&ChildIndex::ZERO].account_xpub
    }

    fn check(wallet: &Wallet) -> Result<(), AccountType> {
        let root = wallet.root_extended_priv_key().unwrap();
        check_accounts(&wallet.accounts, wallet.network, Some(root), Some(&SEED))
    }

    fn ecdsa_places(wallet: &Wallet) -> Vec<AccountType> {
        let ecdsa = |(place, stored)| matches!(stored, Stored::Ecdsa(_)).then_some(place);
        places(&wallet.accounts).into_iter().filter_map(ecdsa).collect()
    }

    #[test]
    fn a_wallets_own_accounts_pass() {
        let wallet = full();
        assert_eq!(check(&wallet), Ok(()));
        let mut places: Vec<_> = places(&wallet.accounts).into_iter().map(|(p, _)| p).collect();
        assert_eq!(places.len(), wallet.accounts.count());
        for place in &places {
            assert!(wallet.accounts.contains_account_type(place), "{place}");
        }
        places.sort();
        places.dedup();
        assert_eq!(places.len(), wallet.accounts.count(), "a place twice");
        let kinds: std::collections::HashSet<_> =
            places.iter().map(core::mem::discriminant).collect();
        assert_eq!(kinds.len(), 15, "every kind of account");
    }

    #[test]
    fn a_foreign_key_is_found_in_every_place_but_a_contacts() {
        for place in ecdsa_places(&full()) {
            let mut wallet = full();
            wallet.accounts.account_of_type_mut(place).unwrap().account_xpub = foreign_xpub();
            let want = if place.is_contact_owned() {
                Ok(())
            } else {
                Err(place)
            };
            assert_eq!(check(&wallet), want);

            let mut wallet = full();
            let account = wallet.accounts.account_of_type_mut(place).unwrap();
            account.account_xpub.chain_code = foreign_xpub().chain_code;
            assert_eq!(check(&wallet), want, "chain code");
        }
        let other = self::wallet([4; 64]).accounts.clone();
        let mut wallet = full();
        wallet.accounts.provider_operator_keys = other.provider_operator_keys;
        assert_eq!(check(&wallet), Err(AccountType::ProviderOperatorKeys));
        let mut wallet = full();
        wallet.accounts.provider_platform_keys = other.provider_platform_keys;
        assert_eq!(check(&wallet), Err(AccountType::ProviderPlatformKeys));
        wallet.accounts.identity_registration.as_mut().unwrap().account_xpub = foreign_xpub();
        assert_eq!(check(&wallet), Err(AccountType::IdentityRegistration), "the first");
    }

    /// Calling a stranger's key a contact's, or another network's, does not hide it. This holds
    /// for a wallet without a root key too.
    #[test]
    fn an_account_must_carry_the_type_and_network_of_its_place() {
        let check_both = |wallet: &Wallet, place| {
            assert_eq!(check(wallet), Err(place));
            let keyless = check_accounts(&wallet.accounts, wallet.network, None, None);
            assert_eq!(keyless, Err(place));
        };
        for place in ecdsa_places(&full()) {
            let mut wallet = full();
            wallet.accounts.account_of_type_mut(place).unwrap().account_type = contact(9);
            check_both(&wallet, place);
            let mut wallet = full();
            wallet.accounts.account_of_type_mut(place).unwrap().network = Network::Mainnet;
            check_both(&wallet, place);
        }
        let mut wallet = full();
        wallet.accounts.provider_operator_keys.as_mut().unwrap().account_type = contact(9);
        check_both(&wallet, AccountType::ProviderOperatorKeys);
        let mut wallet = full();
        wallet.accounts.provider_platform_keys.as_mut().unwrap().network = Network::Mainnet;
        check_both(&wallet, AccountType::ProviderPlatformKeys);
    }

    #[test]
    fn every_account_can_be_removed() {
        let all: Vec<_> = places(&full().accounts).into_iter().map(|(place, _)| place).collect();
        for place in &all {
            let mut wallet = full();
            assert_eq!(wallet.remove_account(place), Ok(true));
            let left: Vec<_> = places(&wallet.accounts).into_iter().map(|(p, _)| p).collect();
            assert!(left.len() == all.len() - 1 && !left.contains(place), "{place:?}");
            assert_eq!(wallet.remove_account(place), Ok(false));
        }
    }

    #[test]
    fn given_accounts_are_named_by_place_key_and_chain_code() {
        let wallet = full();
        let ids = |wallet: &Wallet, root, seed| given_accounts(&wallet.accounts, root, seed);
        let all = ids(&wallet, false, false);
        assert_eq!(all.len(), wallet.accounts.count() - 2, "all but the contacts'");
        assert_eq!(ids(&wallet, true, true), [[0; 32]; 0]);
        let seed_accounts = ids(&wallet, true, false);
        assert_eq!(seed_accounts.len(), 2);
        assert!(seed_accounts.iter().all(|id| all.contains(id)));
        let mut distinct = all.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), all.len());

        let changed = |edit: &dyn Fn(&mut Account)| {
            let mut wallet = full();
            edit(wallet.accounts.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap());
            ids(&wallet, false, false) != all
        };
        assert!(!changed(&|_| {}));
        assert!(changed(&|account| account.account_xpub.public_key = foreign_xpub().public_key));
        assert!(changed(&|account| account.account_xpub.chain_code = foreign_xpub().chain_code));
        // The same key in another place.
        let mut moved = full();
        let account =
            moved.accounts.standard_bip44_accounts.remove(&ChildIndex::new_const(7)).unwrap();
        moved.accounts.standard_bip44_accounts.insert(ChildIndex::new_const(8), account);
        assert_ne!(ids(&moved, false, false), all);
        let other = self::wallet([4; 64]).accounts.clone();
        let mut bls = full();
        bls.accounts.provider_operator_keys = other.provider_operator_keys;
        assert_ne!(ids(&bls, true, false), seed_accounts);
        let mut eddsa = full();
        eddsa.accounts.provider_platform_keys = other.provider_platform_keys;
        assert_ne!(ids(&eddsa, true, false), seed_accounts);
    }

    /// Keys the wallet cannot derive are the caller's: any key without a root key, and the BLS
    /// and Ed25519 ones without a seed.
    #[test]
    fn keys_the_wallet_cannot_derive_are_not_judged() {
        let mut wallet = full();
        let other = self::wallet([4; 64]).accounts.clone();
        wallet.accounts.provider_operator_keys = other.provider_operator_keys;
        wallet.accounts.provider_platform_keys = other.provider_platform_keys;
        let root = wallet.root_extended_priv_key().unwrap();
        let check = |accounts: &AccountCollection, root| {
            check_accounts(accounts, Network::Testnet, root, None)
        };
        assert_eq!(check(&wallet.accounts, Some(root)), Ok(()));
        let mut foreign = wallet.accounts.clone();
        foreign.standard_bip44_accounts.get_mut(&ChildIndex::ZERO).unwrap().account_xpub =
            foreign_xpub();
        assert_eq!(check(&foreign, None), Ok(()));
        assert!(check(&foreign, Some(root)).is_err());
    }
}
