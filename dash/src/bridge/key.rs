//! secp256k1 keys. Each keeps whether its public key serializes compressed.

use dashcore_crypto::dash_pkc::ecdsa::{
    Compression, EcdsaPublicKey as BasePublicKey, EcdsaSecretKey as BaseSecretKey,
};

use super::{BridgeError, from_base_error, to_base_error};
use crate::ecdsa::EcdsaSecretKey;
use crate::{Network, PrivateKey, PublicKey};

/// base-sdk's public key, compressed or not as this one is.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses the encoding.
pub fn public_key_to_base(key: &PublicKey) -> Result<BasePublicKey, BridgeError> {
    key.with_serialized(BasePublicKey::from_bytes).map_err(|e| to_base_error("public key", e))
}

/// This crate's public key, compressed or not as base-sdk's is.
///
/// # Errors
///
/// [`BridgeError::FromBase`] for a hybrid key: [`PublicKey`] has no hybrid form, and any other
/// form of the key has another hash and so another address.
pub fn public_key_from_base(key: &BasePublicKey) -> Result<PublicKey, BridgeError> {
    PublicKey::from_slice(&key.to_bytes()).map_err(|e| from_base_error("public key", e))
}

/// base-sdk's secret key. It doesn't carry the network.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses the scalar.
pub fn private_key_to_base(key: &PrivateKey) -> Result<BaseSecretKey, BridgeError> {
    BaseSecretKey::from_bytes(&key.inner.to_bytes(), Compression::from(key.compressed))
        .map_err(|e| to_base_error("secret key", e))
}

/// This crate's [`PrivateKey`] for `network`.
///
/// # Errors
///
/// [`BridgeError::FromBase`] if this crate refuses the scalar.
pub fn private_key_from_base(
    key: &BaseSecretKey,
    network: Network,
) -> Result<PrivateKey, BridgeError> {
    Ok(PrivateKey {
        compressed: key.is_compressed(),
        network,
        inner: EcdsaSecretKey::from_bytes(&key.to_bytes())
            .map_err(|e| from_base_error("secret key", e))?,
    })
}
