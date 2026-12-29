//! The masternode keys of a wallet (DIP-3), in the forms the mobile wallets show.
//!
//! Every key comes from the wallet's own root key or seed, whether or not the wallet has the
//! account of that kind, and is the one Dash Wallet for iOS and Android has at the same index.

#[cfg(feature = "bls")]
use dashcore::bls_sig_utils::{BlsError, BlsPkBytes, BlsScheme, BlsSkBytes};
#[cfg(feature = "eddsa")]
use dashcore::eddsa::{EddsaPkBytes, EddsaPkHash, EddsaSecretKey, EddsaSkBytes};
use dashcore::PrivateKey;
#[cfg(any(feature = "bls", feature = "eddsa"))]
use zeroize::Zeroizing;

use super::Wallet;
#[cfg(feature = "bls")]
use crate::account::BLSAccount;
#[cfg(feature = "eddsa")]
use crate::account::EdDSAAccount;
use crate::bip32::ChildIndex;
use crate::crypto::SecretUse;
#[cfg(any(feature = "bls", feature = "eddsa"))]
use crate::error::Error;
use crate::error::Result;
use crate::{AccountType, ChildNumber};

/// A masternode operator's BLS key.
#[cfg(feature = "bls")]
#[derive(Debug, Clone)]
pub struct OperatorKey {
    secret: BlsSkBytes,
    public: BlsPkBytes,
    public_legacy: BlsPkBytes,
}

#[cfg(feature = "bls")]
impl OperatorKey {
    /// The secret key, big-endian as in Core's `masternodeblsprivkey`.
    pub fn secret_key(&self) -> &BlsSkBytes {
        &self.secret
    }

    /// The public key in the basic scheme, as registrations have it since v19.
    pub fn public_key(&self) -> &BlsPkBytes {
        &self.public
    }

    /// The same public key in the legacy scheme.
    pub fn public_key_legacy(&self) -> &BlsPkBytes {
        &self.public_legacy
    }
}

/// An Evo masternode's Platform node key (Ed25519).
#[cfg(feature = "eddsa")]
#[derive(Debug, Clone)]
pub struct PlatformNodeKey {
    secret: EddsaSkBytes,
    public: EddsaPkBytes,
}

#[cfg(feature = "eddsa")]
impl PlatformNodeKey {
    /// The secret key: the 32-byte Ed25519 seed.
    pub fn secret_key(&self) -> &EddsaSkBytes {
        &self.secret
    }

    /// The public key.
    pub fn public_key(&self) -> &EddsaPkBytes {
        &self.public
    }

    /// The Platform node ID, which the registration names. The wallets show its `to_string()`,
    /// the reverse of its `to_bytes()`.
    pub fn node_id(&self) -> EddsaPkHash {
        self.public.into()
    }

    /// The key as Tenderdash's `node_key.json` and dashmate take it: the secret key and then the
    /// public key, in base64.
    pub fn to_tenderdash_base64(&self) -> Zeroizing<String> {
        let mut pair = Zeroizing::new([0u8; 64]);
        pair[..32].copy_from_slice(self.secret.as_bytes());
        pair[32..].copy_from_slice(self.public.as_bytes());
        Zeroizing::new(crate::message::encode_base64(&*pair))
    }
}

impl Wallet {
    /// The owner key at `index` (`m/9'/coin'/3'/2'/index`). Its P2PKH address is the owner
    /// address of a registration.
    ///
    /// # Errors
    /// `InvalidState` while the wallet is locked or unlocked for mixing only;
    /// `InvalidParameter` for a wallet without a root key; `Bip32` for an index of 2^31 or more.
    pub fn masternode_owner_key(&self, index: u32) -> Result<PrivateKey> {
        self.masternode_ecdsa_key(AccountType::ProviderOwnerKeys, index)
    }

    /// The voting key at `index` (`m/9'/coin'/3'/1'/index`).
    ///
    /// # Errors
    /// Those of [`masternode_owner_key`](Self::masternode_owner_key).
    pub fn masternode_voting_key(&self, index: u32) -> Result<PrivateKey> {
        self.masternode_ecdsa_key(AccountType::ProviderVotingKeys, index)
    }

    /// The operator key at `index` (`m/9'/coin'/3'/3'/index` in the BLS scheme).
    ///
    /// # Errors
    /// Those of [`masternode_owner_key`](Self::masternode_owner_key), and `InvalidParameter`
    /// for a wallet made from an extended key, which has no seed.
    #[cfg(feature = "bls")]
    pub fn masternode_operator_key(&self, index: u32) -> Result<OperatorKey> {
        let seed = self.masternode_seed()?;
        let index = ChildIndex::new(index)?;
        let secret = BLSAccount::operator_private_key_at(&seed[..], self.network, index)?;
        let key_error = |e: BlsError| Error::KeyError(e.to_string());
        let public = secret.as_scheme(BlsScheme::Modern).public_key().map_err(key_error)?;
        let public_legacy =
            public.as_scheme(BlsScheme::Modern).reencode(BlsScheme::Legacy).map_err(key_error)?;
        Ok(OperatorKey {
            secret,
            public,
            public_legacy,
        })
    }

    /// The Platform node key at `index` (`m/9'/coin'/3'/4'/index'` in the Ed25519 scheme).
    ///
    /// # Errors
    /// Those of [`masternode_operator_key`](Self::masternode_operator_key).
    #[cfg(feature = "eddsa")]
    pub fn masternode_platform_key(&self, index: u32) -> Result<PlatformNodeKey> {
        let seed = self.masternode_seed()?;
        let index = ChildIndex::new(index)?;
        let secret = EdDSAAccount::platform_node_key_at(&seed[..], self.network, index)?;
        let public = EddsaSecretKey::from(secret.clone()).public_key().into();
        Ok(PlatformNodeKey {
            secret,
            public,
        })
    }

    fn masternode_ecdsa_key(&self, account: AccountType, index: u32) -> Result<PrivateKey> {
        self.require(SecretUse::Export).map_err(Self::secret_access_error)?;
        let index = ChildNumber::Normal(ChildIndex::new(index)?);
        let path = account.derivation_path(self.network).into_child(index);
        Ok(PrivateKey::new(self.derive_private_key(&path)?, self.network))
    }

    #[cfg(any(feature = "bls", feature = "eddsa"))]
    fn masternode_seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        self.try_wallet_seed_bytes()
            .map_err(Self::secret_access_error)?
            .ok_or_else(|| Error::InvalidParameter("the wallet has no seed".to_string()))
    }
}
