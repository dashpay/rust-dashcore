//! Addresses and the network they belong to.

use dash_params::Network as BaseNetwork;
use dash_script::Recipient;

use super::hash::{
    pubkey_hash_from_base, pubkey_hash_to_base, script_hash_from_base, script_hash_to_base,
};
use super::{BridgeError, from_base_error};
use crate::Network;
use crate::address::{Address, Payload};

/// base-sdk's network, or `None` for a devnet, which base-sdk has no parameters for.
pub fn network_to_base(network: Network) -> Option<BaseNetwork> {
    match network {
        Network::Mainnet => Some(BaseNetwork::Main),
        Network::Testnet => Some(BaseNetwork::Testnet3),
        Network::Regtest => Some(BaseNetwork::Regtest),
        Network::Devnet => None,
    }
}

/// This crate's network.
pub fn network_from_base(network: BaseNetwork) -> Network {
    match network {
        BaseNetwork::Main => Network::Mainnet,
        BaseNetwork::Testnet3 => Network::Testnet,
        BaseNetwork::Regtest => Network::Regtest,
    }
}

/// base-sdk's recipient for an address, which doesn't carry the network.
pub fn address_to_base(address: &Address) -> Recipient {
    match address.payload() {
        Payload::PubkeyHash(hash) => Recipient::PubKeyHash(pubkey_hash_to_base(hash)),
        Payload::ScriptHash(hash) => Recipient::ScriptHash(script_hash_to_base(hash)),
    }
}

/// The address on `network` that pays the same script as `recipient`.
///
/// # Errors
///
/// [`BridgeError::FromBase`] for a bare public key or an unspendable output. Neither has an
/// address: a bare key's P2PKH address pays another script.
pub fn address_from_base(recipient: &Recipient, network: Network) -> Result<Address, BridgeError> {
    let payload = match recipient {
        Recipient::PubKeyHash(hash) => Payload::PubkeyHash(pubkey_hash_from_base(hash)),
        Recipient::ScriptHash(hash) => Payload::ScriptHash(script_hash_from_base(hash)),
        Recipient::PubKey(_) => return Err(from_base_error("address", "a bare public key")),
        Recipient::Unspendable => return Err(from_base_error("address", "an unspendable output")),
    };
    Ok(Address::new(network, payload))
}
