//! The network of a wallet that `WalletManager` imports from an extended key.

use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::{ExtendedPrivKey, ExtendedPubKey, Mnemonic, Network};
use key_wallet_manager::{WalletError, WalletId, WalletManager};
use test_case::test_case;

const DIP14_XPRV: &str = "dpts1vgMVEs9mmv1YLwURCeoTn9CFMZ8JMVhyZuxQSKttNSETR3zydMFHMKTTNDQPf6nnupCCtcNnSu3nKZXAJhaguyoJWD4Ju5PE6PSkBqAKWci7HLz37qmFmZZU6GMkLvNLtST2iV8NmqqbX37c45";
const DIP14_XPUB: &str = "dptp1C5gGd8NzvAke5WNKyRfpDRyvV2UZ3jjrZVZU77qk9yZemMGSdZpkWp7y6wt3FzvFxAHSW8VMCaC1p6Ny5EqWuRm2sjvZLUUFMMwXhmW6eS69qjX958RYBH5R8bUCGZkCfUyQ8UVWcx9katkrRr";
const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

type Manager = WalletManager<ManagedWalletInfo>;

fn master_key(network: Network) -> ExtendedPrivKey {
    let seed = Mnemonic::from_phrase(PHRASE).unwrap().to_seed("");
    ExtendedPrivKey::new_master(network, seed.as_ref()).unwrap()
}

fn import_xprv(manager: &mut Manager, key: &ExtendedPrivKey) -> Result<WalletId, WalletError> {
    let options = WalletAccountCreationOptions::Default;
    manager.import_wallet_from_extended_priv_key(&key.to_string(), 0, options)
}

fn import_xpub(manager: &mut Manager, key: &ExtendedPrivKey) -> Result<WalletId, WalletError> {
    manager.import_wallet_from_xpub(&ExtendedPubKey::from_priv(key).to_string(), 0, false)
}

/// The key gives the same wallet as the phrase, on every network.
#[test_case(Network::Mainnet)]
#[test_case(Network::Testnet)]
#[test_case(Network::Devnet)]
#[test_case(Network::Regtest)]
fn the_wallet_is_for_the_network_of_the_manager(network: Network) {
    let mut phrase = Manager::new(network);
    let options = WalletAccountCreationOptions::Default;
    let id = phrase.create_wallet_from_mnemonic(PHRASE, 0, options).unwrap();

    for import in [import_xprv, import_xpub] {
        let mut manager = Manager::new(network);
        assert_eq!(import(&mut manager, &master_key(network)).unwrap(), id);
        assert_eq!(manager.get_wallet(&id).unwrap().network, network);
        assert!(matches!(
            import(&mut phrase, &master_key(network)),
            Err(WalletError::WalletExists(existing)) if existing == id
        ));
    }
}

#[test_case(Network::Mainnet, Network::Testnet)]
#[test_case(Network::Testnet, Network::Mainnet)]
#[test_case(Network::Devnet, Network::Mainnet)]
#[test_case(Network::Regtest, Network::Mainnet)]
fn a_key_for_another_network_is_refused(network: Network, key_network: Network) {
    for import in [import_xprv, import_xpub] {
        let mut manager = Manager::new(network);
        let error = import(&mut manager, &master_key(key_network)).unwrap_err();
        assert!(matches!(error, WalletError::InvalidNetwork), "{error}");
        assert_eq!(manager.wallet_count(), 0);
    }
}

/// A key with a 256-bit child number is longer than other keys.
#[test]
fn a_dip14_key_is_imported() {
    let options = WalletAccountCreationOptions::None;
    let mut from_xprv = Manager::new(Network::Devnet);
    let mut from_xpub = Manager::new(Network::Devnet);
    let id = from_xprv.import_wallet_from_extended_priv_key(DIP14_XPRV, 0, options).unwrap();
    assert_eq!(from_xpub.import_wallet_from_xpub(DIP14_XPUB, 0, false).unwrap(), id);
    assert_eq!(from_xpub.get_wallet(&id).unwrap().network, Network::Devnet);
}

#[test]
fn a_text_longer_than_a_key_is_refused() {
    let mut manager = Manager::new(Network::Testnet);
    let text = "t".repeat(152);
    let options = WalletAccountCreationOptions::Default;
    for result in [
        manager.import_wallet_from_extended_priv_key(&text, 0, options),
        manager.import_wallet_from_xpub(&text, 0, false),
        manager.import_wallet_from_account_xpub(&text, 0, false),
    ] {
        assert!(
            matches!(&result, Err(WalletError::InvalidParameter(e)) if e.contains("too long")),
            "{result:?}"
        );
    }
}
