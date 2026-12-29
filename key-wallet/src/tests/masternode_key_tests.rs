//! The masternode keys against the mobile wallets' own vectors.
//!
//! Mainnet: dashj `AuthenticationGroupExtensionTest.keyTest` (420b9d3473), which Dash Wallet for
//! Android runs on. Testnet: a registration in DashSync's `DSProviderTransactionsTests`
//! (d3c1497a7b), which that test builds again from the keys of the same phrase.

use dashcore::{Address, PrivateKey};
use hex_conservative::DisplayHex;

#[cfg(feature = "bls")]
use crate::account::BLSAccount;
#[cfg(feature = "eddsa")]
use crate::account::EdDSAAccount;
#[cfg(any(feature = "bls", feature = "eddsa"))]
use crate::bip32::ChildIndex;
use crate::crypto::{KdfParams, KdfPolicy, UnlockMode};
use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::managed_account::managed_core_keys_account::ManagedCoreKeysAccount;
use crate::wallet::initialization::WalletAccountCreationOptions;
use crate::wallet::managed_wallet_info::ManagedWalletInfo;
use crate::wallet::Wallet;
use crate::{Error, ExtendedPrivKey, Mnemonic, Network};

const PHRASE: &str =
    "enemy check owner stumble unaware debris suffer peanut good fabric bleak outside";

fn wallet(network: Network, accounts: WalletAccountCreationOptions) -> Wallet {
    Wallet::from_mnemonic(Mnemonic::from_phrase(PHRASE).unwrap(), network, accounts).unwrap()
}

fn address(key: &PrivateKey) -> String {
    Address::p2pkh(&key.public_key(), key.network).to_string()
}

fn assert_mainnet_keys(wallet: &Wallet) {
    let owner = wallet.masternode_owner_key(0).unwrap();
    assert_eq!(
        owner.inner.to_bytes().to_lower_hex_string(),
        "bfefac8ea784dc6261348efd847c99863c4707427bf02e3ca97eb356b7e3a3ad"
    );
    assert_eq!(
        owner.public_key().to_bytes().to_lower_hex_string(),
        "03877e1b244bea3d8428bb1d295b1a17a7970ed0c11b735b07536ef2e48b77c0fc"
    );
    assert_eq!(address(&owner), "XpPxDdCV5is57YvZyDejDchDH4GjUHrBc8");
    assert_eq!(owner.to_wif(), "XHijNmcUwgsGNYqyXbF9FRAern3PVSe6TkR8w7NwPEByVbUnztFG");

    let voting = wallet.masternode_voting_key(0).unwrap();
    assert_eq!(
        voting.inner.to_bytes().to_lower_hex_string(),
        "7d236be7e7cdbd44a679ff39028521fda0e7e026cf553fdb0eb355fe861c09b1"
    );
    assert_eq!(address(&voting), "XbcgsvqyH7FGYCcQ7wTL9MXTgUpADsrq6J");
}

#[cfg(feature = "bls")]
fn assert_mainnet_operator_key(wallet: &Wallet) {
    let operator = wallet.masternode_operator_key(0).unwrap();
    assert_eq!(
        operator.secret_key().to_bytes().to_lower_hex_string(),
        "0461b8370ac28e7d7c453ab769d6edc97e9a79e400ae100bfbbf7ea9d834fd2c"
    );
    // dashj's `getPubKey` is the legacy encoding; the basic one below has other flag bits and is
    // not in dashj's test.
    assert_eq!(
        operator.public_key_legacy().to_bytes().to_lower_hex_string(),
        "8efa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5"
    );
    assert_eq!(
        operator.public_key().to_bytes().to_lower_hex_string(),
        "aefa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5"
    );
}

#[cfg(feature = "eddsa")]
fn assert_mainnet_platform_key(wallet: &Wallet) {
    let platform = wallet.masternode_platform_key(0).unwrap();
    assert_eq!(
        platform.secret_key().to_bytes().to_lower_hex_string(),
        "7898dbaa7ab9b550e3befcd53dc276777ffc8a27124f830c04e17fcf74b9e071"
    );
    assert_eq!(
        platform.public_key().to_bytes().to_lower_hex_string(),
        "08e2698fdcaa0af8416966ba9349b0c8dfaa80ed7f4094e032958a343e45f4b6"
    );
    assert_eq!(platform.node_id().to_string(), "c9bbba6a3ad5e87fb11af4f10458a52d3160259c");
    assert_eq!(
        *platform.to_tenderdash_base64(),
        "eJjbqnq5tVDjvvzVPcJ2d3/8iicST4MMBOF/z3S54HEI4mmP3KoK+EFpZrqTSbDI36qA7X9AlOAylYo0PkX0tg=="
    );
}

fn assert_mainnet(wallet: &Wallet) {
    assert_mainnet_keys(wallet);
    #[cfg(feature = "bls")]
    assert_mainnet_operator_key(wallet);
    #[cfg(feature = "eddsa")]
    assert_mainnet_platform_key(wallet);
}

#[test]
fn mainnet_keys_match_dashj() {
    // The account of a kind need not exist.
    assert_mainnet(&wallet(Network::Mainnet, WalletAccountCreationOptions::None));
}

#[test]
fn an_encrypted_wallet_exports_only_while_unlocked() {
    let policy = KdfPolicy::allow_weak_for_tests();
    let mut wallet = wallet(Network::Mainnet, WalletAccountCreationOptions::Default);
    wallet.encrypt(b"pass", KdfParams::TEST, &policy).unwrap();

    let refused = |wallet: &Wallet| {
        let locked = |error| matches!(error, Error::InvalidState(_));
        assert!(locked(wallet.masternode_owner_key(0).unwrap_err()));
        assert!(locked(wallet.masternode_voting_key(0).unwrap_err()));
        #[cfg(feature = "bls")]
        assert!(locked(wallet.masternode_operator_key(0).unwrap_err()));
        #[cfg(feature = "eddsa")]
        assert!(locked(wallet.masternode_platform_key(0).unwrap_err()));
    };
    refused(&wallet);
    let _ = wallet.unlock(b"pass", UnlockMode::MixingOnly, &policy).unwrap();
    refused(&wallet);
    let _ = wallet.unlock(b"pass", UnlockMode::Full, &policy).unwrap();
    assert_mainnet(&wallet);
}

#[test]
fn a_wallet_exports_only_keys_it_has_the_secret_of() {
    let refused = |error| matches!(error, Error::InvalidParameter(_));

    let seed = Mnemonic::from_phrase(PHRASE).unwrap().to_seed("");
    let master = ExtendedPrivKey::new_master(Network::Mainnet, &seed[..]).unwrap();
    let extended = Wallet::from_extended_key(master, WalletAccountCreationOptions::None).unwrap();
    assert_mainnet_keys(&extended);

    let full = wallet(Network::Mainnet, WalletAccountCreationOptions::Default);
    let mut external = full.clone();
    external.downgrade_to_external_signable();
    let watching = full.to_watch_only();
    let seedless = Wallet::new_seedless(Network::Mainnet).unwrap();
    for wallet in [&external, &watching, &seedless] {
        assert!(refused(wallet.masternode_owner_key(0).unwrap_err()));
        assert!(refused(wallet.masternode_voting_key(0).unwrap_err()));
    }

    #[cfg(any(feature = "bls", feature = "eddsa"))]
    for wallet in [&extended, &external, &watching, &seedless] {
        #[cfg(feature = "bls")]
        assert!(refused(wallet.masternode_operator_key(0).unwrap_err()));
        #[cfg(feature = "eddsa")]
        assert!(refused(wallet.masternode_platform_key(0).unwrap_err()));
    }
}

#[test]
fn the_keys_are_those_the_wallet_watches_for() {
    let wallet = wallet(Network::Testnet, WalletAccountCreationOptions::Default);
    let info = ManagedWalletInfo::from_wallet_with_name(&wallet, "test".to_string(), 0);
    let owner = info.provider_owner_keys_managed_account().unwrap();
    let voting = info.provider_voting_keys_managed_account().unwrap();
    for index in [0, 4] {
        let owner_address = address(&wallet.masternode_owner_key(index).unwrap());
        let voting_address = address(&wallet.masternode_voting_key(index).unwrap());
        assert_eq!(pool_address(owner, index), owner_address);
        assert_eq!(pool_address(voting, index), voting_address);
        assert_ne!(owner_address, voting_address);
    }
}

#[test]
fn an_index_picks_its_own_key_up_to_the_hardened_bit() {
    let refused = |error| matches!(error, Error::Bip32(_));
    #[cfg(any(feature = "bls", feature = "eddsa"))]
    let (seed, one) =
        (Mnemonic::from_phrase(PHRASE).unwrap().to_seed(""), ChildIndex::new_const(1));
    for network in [Network::Mainnet, Network::Testnet] {
        let wallet = wallet(network, WalletAccountCreationOptions::None);
        assert!(refused(wallet.masternode_owner_key(1 << 31).unwrap_err()));
        assert!(refused(wallet.masternode_voting_key(1 << 31).unwrap_err()));
        #[cfg(feature = "bls")]
        {
            let key = |index| wallet.masternode_operator_key(index);
            let expected = BLSAccount::operator_private_key_at(&seed[..], network, one).unwrap();
            assert_eq!(key(1).unwrap().secret_key().as_bytes(), expected.as_bytes());
            assert_ne!(key(0).unwrap().public_key(), key(1).unwrap().public_key());
            assert!(refused(key(1 << 31).unwrap_err()));
        }
        #[cfg(feature = "eddsa")]
        {
            let key = |index| wallet.masternode_platform_key(index);
            let expected = EdDSAAccount::platform_node_key_at(&seed[..], network, one).unwrap();
            assert_eq!(key(1).unwrap().secret_key().as_bytes(), expected.as_bytes());
            assert_ne!(key(0).unwrap().public_key(), key(1).unwrap().public_key());
            assert!(refused(key(1 << 31).unwrap_err()));
        }
    }
}

fn pool_address(account: &ManagedCoreKeysAccount, index: u32) -> String {
    let pools = account.managed_account_type().address_pools();
    pools[0].address_at_index(index).unwrap().to_string()
}

#[cfg(feature = "bls")]
#[test]
fn testnet_keys_match_a_registration_by_dashsync() {
    use dashcore::blockdata::transaction::special_transaction::TransactionPayload;

    let raw = hex_conservative::decode_to_vec(REGISTRATION).unwrap();
    let transaction: dashcore::Transaction = dashcore::consensus::deserialize(&raw).unwrap();
    assert_eq!(
        transaction.txid().to_string(),
        "717d2d4a7d583da184872f4a07e35d897a1be9dd9875b4c017c81cf772e36694"
    );
    let Some(TransactionPayload::ProviderRegistrationPayloadType(payload)) =
        transaction.special_transaction_payload
    else {
        panic!("not a registration");
    };

    let wallet = wallet(Network::Testnet, WalletAccountCreationOptions::None);
    let owner = wallet.masternode_owner_key(0).unwrap();
    let voting = wallet.masternode_voting_key(0).unwrap();
    let operator = wallet.masternode_operator_key(0).unwrap();
    assert_eq!(owner.public_key().pubkey_hash(), payload.owner_key_hash);
    assert_eq!(voting.public_key().pubkey_hash(), payload.voting_key_hash);
    assert_eq!(operator.public_key_legacy().to_bytes(), payload.operator_public_key.to_bytes());
}

#[cfg(feature = "bls")]
const REGISTRATION: &str = "030001000379efbe95cba05893d09f4ec51a71171a3852b54aa958ae35ce43276f5f8f1002000000006a473044022015df39c80ca8595cc197a0be692e9d158dc53bdbc8c6abca0d30c086f338c037022063becdb4f891436de3d2fb21cbf294e9dcb5c1a04bc0ba621867479e46d048cc0121030de5cb8989b6902d98017ab4d42b9244912006b0a1561c1d1ba0e2f3117a39adffffffff79efbe95cba05893d09f4ec51a71171a3852b54aa958ae35ce43276f5f8f1002010000006a47304402205c1bae23b459081b060de14133a20378243bebc05c8e2ed9acdabf6717ae7f9702204027ba0abbcce9ba5b2cb563cbff0190ba8f80e5f8fd6beb07c2c449f194c9be01210270b0f0b71472736a397975a84927314261be815d423006d1bcbc00cd693c3d81ffffffff9d925d6cd8e3a408f472e872d1c2849bc664efda8c7f68f1b3a3efde221bc474010000006a47304402203fa23ec33f91efa026b34e90b15a1fd64ff03242a6a92985b16a25b590e5bae002202d1429374b60b1180cd8b9bd0b432158524f5624d6c5d2d6db8c637c9961a21e0121024c0b09e261253dc40ed572c2d63d0b6cda89154583d75a5ab5a14fba81d70089ffffffff0200e87648170000001976a9143795a62df2eb953c1d08bc996d4089ee5d67e28b88ac438ca95a020000001976a91470ed8f5b5cfd4791c15b9d8a7f829cb6a98da18c88ac00000000d101000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffff010101014e1f3dd03f9ec192b5f275a433bfc90f468ee1a3eb4c157b10706659e25eb362b5d902d809f9160b1688e201ee6e94b40f9b5062d7074683ef05a2d5efb7793c47059c878dfad38a30fafe61575db40f05ab0a08d55119b0aad300001976a9143795a62df2eb953c1d08bc996d4089ee5d67e28b88ac14b33f2231f0df567e0dfb12899c893f5d2d05f6dcc7d9c8c27b68a71191c75400";
