use crate::bip32::{
    ChildIndex, ChildNumber, DerivationPath, Error, ExtendedPrivKey, ExtendedPubKey,
};
#[cfg(feature = "bincode")]
use bincode_derive::{Decode, Encode};
use bitflags::bitflags;
use dashcore::Network;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub enum DerivationPathReference {
    Unknown = 0,
    BIP32 = 1,
    BIP44 = 2,
    BlockchainIdentities = 3,
    ProviderFunds = 4,
    ProviderVotingKeys = 5,
    ProviderOperatorKeys = 6,
    ProviderOwnerKeys = 7,
    ContactBasedFunds = 8,
    ContactBasedFundsRoot = 9,
    ContactBasedFundsExternal = 10,
    BlockchainIdentityCreditRegistrationFunding = 11,
    BlockchainIdentityCreditTopupFunding = 12,
    BlockchainIdentityCreditInvitationFunding = 13,
    ProviderPlatformNodeKeys = 14,
    CoinJoin = 15,
    PlatformPayment = 16,
    BlockchainAssetLockAddressTopupFunding = 17,
    BlockchainAssetLockShieldedAddressTopupFunding = 18,
    Root = 255,
    // Declared after `Root` so the bincode variant index of every earlier variant is unchanged.
    ApplicationSessionAuthentication = 19,
    ApplicationEncryption = 20,
    KeyExchangeSenderRecovery = 21,
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
    pub struct DerivationPathType: u32 {
        const UNKNOWN = 0;
        const CLEAR_FUNDS = 1;
        const ANONYMOUS_FUNDS = 1 << 1;
        const VIEW_ONLY_FUNDS = 1 << 2;
        const SINGLE_USER_AUTHENTICATION = 1 << 3;
        const MULTIPLE_USER_AUTHENTICATION = 1 << 4;
        const PARTIAL_PATH = 1 << 5;
        const PROTECTED_FUNDS = 1 << 6;
        const CREDIT_FUNDING = 1 << 7;

        // Composite flags
        const IS_FOR_AUTHENTICATION = Self::SINGLE_USER_AUTHENTICATION.bits() | Self::MULTIPLE_USER_AUTHENTICATION.bits();
        const IS_FOR_FUNDS = Self::CLEAR_FUNDS.bits()
            | Self::ANONYMOUS_FUNDS.bits()
            | Self::VIEW_ONLY_FUNDS.bits()
            | Self::PROTECTED_FUNDS.bits();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct IndexConstPath<const N: usize> {
    pub indexes: [ChildNumber; N],
    pub reference: DerivationPathReference,
    pub path_type: DerivationPathType,
}

impl<const N: usize> AsRef<[ChildNumber]> for IndexConstPath<N> {
    fn as_ref(&self) -> &[ChildNumber] {
        self.indexes.as_ref()
    }
}

impl<const N: usize> From<IndexConstPath<N>> for DerivationPath {
    fn from(value: IndexConstPath<N>) -> Self {
        DerivationPath::from(value.indexes.as_ref())
    }
}

impl<const N: usize> IndexConstPath<N> {
    pub fn append_path(&self, derivation_path: DerivationPath) -> DerivationPath {
        DerivationPath::from(self.indexes.as_ref()).extend(derivation_path)
    }

    pub fn append(&self, child_number: ChildNumber) -> DerivationPath {
        DerivationPath::from(self.indexes.as_ref()).into_child(child_number)
    }

    pub fn derive_priv_ecdsa_for_master_seed(
        &self,
        seed: &[u8],
        add_derivation_path: DerivationPath,
        network: Network,
    ) -> Result<ExtendedPrivKey, Error> {
        let sk = ExtendedPrivKey::new_master(network, seed)?;
        let path = self.append_path(add_derivation_path);
        sk.derive_priv(&path)
    }

    pub fn derive_pub_ecdsa_for_master_seed(
        &self,
        seed: &[u8],
        add_derivation_path: DerivationPath,
        network: Network,
    ) -> Result<ExtendedPubKey, Error> {
        let sk = self.derive_priv_ecdsa_for_master_seed(seed, add_derivation_path, network)?;
        Ok(ExtendedPubKey::from_priv(&sk))
    }

    pub fn derive_pub_for_master_extended_public_key(
        &self,
        master_extended_public_key: ExtendedPubKey,
        add_derivation_path: DerivationPath,
    ) -> Result<ExtendedPubKey, Error> {
        let path = self.append_path(add_derivation_path);
        master_extended_public_key.derive_pub(&path)
    }
}

// Constants for feature purposes and sub-features
pub const BIP44_PURPOSE: u32 = 44;
// Constants for feature purposes and sub-features
pub const FEATURE_PURPOSE: u32 = 9;
pub const DASH_COIN_TYPE: u32 = 5;
pub const DASH_TESTNET_COIN_TYPE: u32 = 1;
pub const FEATURE_PURPOSE_COINJOIN: u32 = 4;
pub const FEATURE_PURPOSE_IDENTITIES: u32 = 5;
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_AUTHENTICATION: u32 = 0;
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_REGISTRATION: u32 = 1;
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_TOPUP: u32 = 2;
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_INVITATIONS: u32 = 3;
pub const FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_ADDRESS_TOPUP: u32 = 4;
pub const FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_SHIELDED_ADDRESS_TOPUP: u32 = 5;
/// DIP-13 application session authentication sub-feature:
/// `m/9'/coin_type'/5'/6'/key_type'/identity_id'/request_id'`.
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_SESSION_AUTHENTICATION: u32 = 6;
/// DIP-13 application encryption sub-feature:
/// `m/9'/coin_type'/5'/7'/key_type'/identity_id'/contract_id'/key_purpose'`.
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_ENCRYPTION: u32 = 7;
/// DIP-13 key exchange sender recovery sub-feature: `m/9'/coin_type'/5'/8'/identity_index'`, every
/// level hardened. The 32-byte private key at the path is the identity's sender recovery secret.
/// No public key of the path is ever published.
pub const FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_KEY_EXCHANGE_SENDER_RECOVERY: u32 = 8;
pub const FEATURE_PURPOSE_DASHPAY: u32 = 15;
/// DIP-15 auto-accept feature index: the derivation family
/// `m/9'/coin_type'/16'/expiry'` holding the shareable, expiry-bounded
/// bearer keys that a DashPay user embeds in an auto-accept QR (`dapk`) so a
/// scanned contact request auto-establishes. Consumers (the platform wallet's
/// auto-accept path builder and the FFI signer's raw-key export gate) must
/// reference this constant rather than a local literal.
pub const FEATURE_PURPOSE_DASHPAY_AUTO_ACCEPT: u32 = 16;
/// DIP-15 contactInfo `encToUserId` hardened child (`root / 65536' / index'`,
/// where `root` is the owner's identity-authentication path): derives the
/// AES key that encrypts the contact id in a `contactInfo` document.
pub const DASHPAY_CONTACT_INFO_ENC_TO_USER_ID_CHILD: u32 = 1 << 16;
/// DIP-15 contactInfo `privateData` hardened child (`root / 65537' / index'`):
/// derives the AES key that encrypts the private-data blob in a `contactInfo`
/// document.
pub const DASHPAY_CONTACT_INFO_PRIVATE_DATA_CHILD: u32 = (1 << 16) + 1;
/// DIP-17: Platform Payment Addresses feature index
pub const FEATURE_PURPOSE_PLATFORM_PAYMENT: u32 = 17;
pub const DASH_BIP44_PATH_MAINNET: IndexConstPath<2> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(BIP44_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
    ],
    reference: DerivationPathReference::BIP44,
    path_type: DerivationPathType::CLEAR_FUNDS,
};

pub const DASH_BIP44_PATH_TESTNET: IndexConstPath<2> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(BIP44_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
    ],
    reference: DerivationPathReference::BIP44,
    path_type: DerivationPathType::CLEAR_FUNDS,
};

// DashPay Root Paths
pub const DASHPAY_ROOT_PATH_MAINNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_DASHPAY)),
    ],
    reference: DerivationPathReference::ContactBasedFunds,
    path_type: DerivationPathType::CLEAR_FUNDS,
};

pub const DASHPAY_ROOT_PATH_TESTNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_DASHPAY)),
    ],
    reference: DerivationPathReference::ContactBasedFunds,
    path_type: DerivationPathType::CLEAR_FUNDS,
};
// CoinJoin Paths

pub const COINJOIN_PATH_MAINNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_COINJOIN)),
    ],
    reference: DerivationPathReference::CoinJoin,
    path_type: DerivationPathType::ANONYMOUS_FUNDS,
};
pub const COINJOIN_PATH_TESTNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_COINJOIN)),
    ],
    reference: DerivationPathReference::CoinJoin,
    path_type: DerivationPathType::ANONYMOUS_FUNDS,
};

pub const IDENTITY_REGISTRATION_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_REGISTRATION,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditRegistrationFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

pub const IDENTITY_REGISTRATION_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_REGISTRATION,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditRegistrationFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

// Identity Top-Up Paths
pub const IDENTITY_TOPUP_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_TOPUP)),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

pub const IDENTITY_TOPUP_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_TOPUP)),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

// Identity Invitation Paths
pub const IDENTITY_INVITATION_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_INVITATIONS,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditInvitationFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

pub const IDENTITY_INVITATION_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_INVITATIONS,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentityCreditInvitationFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

// Asset Lock Address Top-Up Paths
pub const ASSET_LOCK_ADDRESS_TOPUP_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_ADDRESS_TOPUP,
        )),
    ],
    reference: DerivationPathReference::BlockchainAssetLockAddressTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

pub const ASSET_LOCK_ADDRESS_TOPUP_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_ADDRESS_TOPUP,
        )),
    ],
    reference: DerivationPathReference::BlockchainAssetLockAddressTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

// Asset Lock Shielded Address Top-Up Paths
pub const ASSET_LOCK_SHIELDED_ADDRESS_TOPUP_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_SHIELDED_ADDRESS_TOPUP,
        )),
    ],
    reference: DerivationPathReference::BlockchainAssetLockShieldedAddressTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

pub const ASSET_LOCK_SHIELDED_ADDRESS_TOPUP_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_ASSET_LOCK_SUBFEATURE_SHIELDED_ADDRESS_TOPUP,
        )),
    ],
    reference: DerivationPathReference::BlockchainAssetLockShieldedAddressTopupFunding,
    path_type: DerivationPathType::CREDIT_FUNDING,
};

// Authentication Keys Paths
pub const IDENTITY_AUTHENTICATION_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_AUTHENTICATION,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentities,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

pub const IDENTITY_AUTHENTICATION_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_AUTHENTICATION,
        )),
    ],
    reference: DerivationPathReference::BlockchainIdentities,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

// Application Session Authentication Keys Paths
pub const APPLICATION_SESSION_AUTHENTICATION_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_SESSION_AUTHENTICATION,
        )),
    ],
    reference: DerivationPathReference::ApplicationSessionAuthentication,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

pub const APPLICATION_SESSION_AUTHENTICATION_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_SESSION_AUTHENTICATION,
        )),
    ],
    reference: DerivationPathReference::ApplicationSessionAuthentication,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

// Application Encryption Keys Paths
pub const APPLICATION_ENCRYPTION_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_ENCRYPTION,
        )),
    ],
    reference: DerivationPathReference::ApplicationEncryption,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

pub const APPLICATION_ENCRYPTION_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_APPLICATION_ENCRYPTION,
        )),
    ],
    reference: DerivationPathReference::ApplicationEncryption,
    path_type: DerivationPathType::SINGLE_USER_AUTHENTICATION,
};

/// Root of the key exchange sender recovery paths on mainnet, `m/9'/5'/5'/8'`.
/// [`DerivationPath::key_exchange_sender_recovery_path`] appends the hardened identity index.
pub const KEY_EXCHANGE_SENDER_RECOVERY_PATH_MAINNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_KEY_EXCHANGE_SENDER_RECOVERY,
        )),
    ],
    reference: DerivationPathReference::KeyExchangeSenderRecovery,
    // The secret is neither funds nor an authentication key, so the path type sets no flag.
    path_type: DerivationPathType::UNKNOWN,
};

/// Root of the key exchange sender recovery paths on every network but mainnet, `m/9'/1'/5'/8'`.
/// [`DerivationPath::key_exchange_sender_recovery_path`] appends the hardened identity index.
pub const KEY_EXCHANGE_SENDER_RECOVERY_PATH_TESTNET: IndexConstPath<4> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_IDENTITIES)),
        ChildNumber::Hardened(ChildIndex::new_const(
            FEATURE_PURPOSE_IDENTITIES_SUBFEATURE_KEY_EXCHANGE_SENDER_RECOVERY,
        )),
    ],
    reference: DerivationPathReference::KeyExchangeSenderRecovery,
    path_type: DerivationPathType::UNKNOWN,
};

// DIP-17: Platform Payment Address Paths
// Path: m/9'/coin_type'/17'/account'/key_class'/index
// Note: The full path includes account'/key_class'/index which is appended during derivation

/// Platform Payment root path for mainnet: m/9'/5'/17'
pub const PLATFORM_PAYMENT_ROOT_PATH_MAINNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_PLATFORM_PAYMENT)),
    ],
    reference: DerivationPathReference::PlatformPayment,
    path_type: DerivationPathType::CLEAR_FUNDS,
};

/// Platform Payment root path for testnet: m/9'/1'/17'
pub const PLATFORM_PAYMENT_ROOT_PATH_TESTNET: IndexConstPath<3> = IndexConstPath {
    indexes: [
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE)),
        ChildNumber::Hardened(ChildIndex::new_const(DASH_TESTNET_COIN_TYPE)),
        ChildNumber::Hardened(ChildIndex::new_const(FEATURE_PURPOSE_PLATFORM_PAYMENT)),
    ],
    reference: DerivationPathReference::PlatformPayment,
    path_type: DerivationPathType::CLEAR_FUNDS,
};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u32)]
pub enum KeyDerivationType {
    ECDSA = 0,
    BLS = 1,
}

impl From<KeyDerivationType> for u32 {
    fn from(val: KeyDerivationType) -> Self {
        match val {
            KeyDerivationType::ECDSA => 0,
            KeyDerivationType::BLS => 1,
        }
    }
}

/// The `key_purpose'` level of a DIP-13 application encryption path: the Platform identity key
/// purpose the derived key is registered with.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u32)]
pub enum ApplicationKeyPurpose {
    Encryption = 1,
    Decryption = 2,
}

impl From<ApplicationKeyPurpose> for u32 {
    fn from(val: ApplicationKeyPurpose) -> Self {
        match val {
            ApplicationKeyPurpose::Encryption => 1,
            ApplicationKeyPurpose::Decryption => 2,
        }
    }
}

/// The key type level of a path in the Dash hardened tree: Dash Platform's number for the key
/// type. ECDSA `0` and BLS `1` of [`KeyDerivationType`] use the same numbers but derive with BIP32,
/// and ECDSA P-384 `10` derives in the P-384 tree of [`P384KeyPath`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
#[repr(u32)]
pub enum HardenedKeyType {
    /// ML-DSA-65 of FIPS 204, Platform's `ML_DSA_65`.
    MlDsa65 = 5,
    /// ML-KEM-768 of FIPS 203, Platform's `ML_KEM_768`.
    MlKem768 = 6,
    /// ML-KEM-1024 of FIPS 203, Platform's `ML_KEM_1024`.
    MlKem1024 = 7,
    /// SLH-DSA-SHA2-128s of FIPS 205, Platform's `SLH_DSA_SHA2_128S`.
    SlhDsaSha2128s = 8,
    /// ML-DSA-65 of FIPS 204 with the public key stored as its SHA-256, Platform's
    /// `ML_DSA_65_HASH256`. Its own key type level makes it a different key from `MlDsa65`.
    MlDsa65Hash256 = 9,
    /// The ML-DSA-65 and ECDSA P-384 composite of RFC 10073, Platform's `ML_DSA_65_ECDSA_P384`.
    /// The number is provisional until Platform adds the key type.
    MlDsa65EcdsaP384 = 11,
    /// ML-DSA-44 of FIPS 204. Platform has no such key type yet, so it takes none of these keys.
    /// The number is provisional, and another number would change every key derived with it.
    MlDsa44 = 12,
    /// The ML-KEM-768 and ECDH P-384 composite `id-MLKEM768-ECDH-P384-SHA3-256` of
    /// draft-ietf-lamps-pq-composite-kem, Platform's `ML_KEM_768_ECDH_P384`. The number is
    /// provisional until Platform adds the key type.
    MlKem768EcdhP384 = 13,
    /// The composite of [`Self::MlDsa65EcdsaP384`] with the public key stored as its SHA-256,
    /// Platform's `ML_DSA_65_ECDSA_P384_HASH256`. Its own key type level makes it a different key
    /// from `MlDsa65EcdsaP384`. The number is provisional until Platform adds the key type.
    MlDsa65EcdsaP384Hash256 = 14,
}

impl From<HardenedKeyType> for u32 {
    fn from(val: HardenedKeyType) -> Self {
        val as u32
    }
}

/// The path of a key in the Dash hardened tree, and the type of the key at its end. Every level is
/// hardened. No DIP defines these layouts yet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HardenedKeyPath {
    key_type: HardenedKeyType,
    path: DerivationPath,
}

impl HardenedKeyPath {
    /// Returns `m/9'/coin_type'/5'/0'/key_type'/identity_index'/key_index'` in the hardened tree.
    pub fn identity_authentication(
        network: Network,
        key_type: HardenedKeyType,
        identity_index: ChildIndex,
        key_index: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => IDENTITY_AUTHENTICATION_PATH_MAINNET,
            _ => IDENTITY_AUTHENTICATION_PATH_TESTNET,
        };
        Self::under(
            root,
            key_type,
            [
                ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
                ChildNumber::Hardened(identity_index),
                ChildNumber::Hardened(key_index),
            ],
        )
    }

    /// Returns `m/9'/coin_type'/5'/6'/key_type'/identity_id'/request_id'` in the hardened tree. The
    /// identity id and request id are 256-bit children.
    pub fn application_session_authentication(
        network: Network,
        key_type: HardenedKeyType,
        identity_id: [u8; 32],
        request_id: [u8; 32],
    ) -> Self {
        let root = match network {
            Network::Mainnet => APPLICATION_SESSION_AUTHENTICATION_PATH_MAINNET,
            _ => APPLICATION_SESSION_AUTHENTICATION_PATH_TESTNET,
        };
        Self::under(
            root,
            key_type,
            [
                ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
                ChildNumber::Hardened256(identity_id),
                ChildNumber::Hardened256(request_id),
            ],
        )
    }

    /// Returns `m/9'/coin_type'/5'/7'/key_type'/identity_id'/contract_id'/key_purpose'/rotation'`
    /// in the hardened tree, where the ids are 256-bit children. Dash Platform, not this function,
    /// checks that `key_type` suits `key_purpose`.
    pub fn application_encryption(
        network: Network,
        key_type: HardenedKeyType,
        identity_id: [u8; 32],
        contract_id: [u8; 32],
        key_purpose: ApplicationKeyPurpose,
        rotation: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => APPLICATION_ENCRYPTION_PATH_MAINNET,
            _ => APPLICATION_ENCRYPTION_PATH_TESTNET,
        };
        Self::under(
            root,
            key_type,
            [
                ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
                ChildNumber::Hardened256(identity_id),
                ChildNumber::Hardened256(contract_id),
                ChildNumber::Hardened(ChildIndex::new_const(key_purpose.into())),
                ChildNumber::Hardened(rotation),
            ],
        )
    }

    /// Returns `m/9'/coin_type'/17'/account'/key_class'/key_type'/index'` in the hardened tree.
    /// DIP-17's path has no key type level and a non-hardened index, so it finds none of these.
    pub fn platform_payment(
        network: Network,
        account: ChildIndex,
        key_class: ChildIndex,
        key_type: HardenedKeyType,
        index: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => PLATFORM_PAYMENT_ROOT_PATH_MAINNET,
            _ => PLATFORM_PAYMENT_ROOT_PATH_TESTNET,
        };
        Self::under(
            root,
            key_type,
            [
                ChildNumber::Hardened(account),
                ChildNumber::Hardened(key_class),
                ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
                ChildNumber::Hardened(index),
            ],
        )
    }

    /// Returns `m/9'/coin_type'/15'/account'/key_type'/user_identity_id'/friend_identity_id'/index'`
    /// in the hardened tree, the ids being 256-bit children. The key receives what the friend pays
    /// the user. The friend gets addresses, as the tree has no extended public key to give.
    pub fn dashpay_receiving_funds(
        network: Network,
        account: ChildIndex,
        key_type: HardenedKeyType,
        user_identity_id: [u8; 32],
        friend_identity_id: [u8; 32],
        index: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => DASHPAY_ROOT_PATH_MAINNET,
            _ => DASHPAY_ROOT_PATH_TESTNET,
        };
        Self::under(
            root,
            key_type,
            [
                ChildNumber::Hardened(account),
                ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
                ChildNumber::Hardened256(user_identity_id),
                ChildNumber::Hardened256(friend_identity_id),
                ChildNumber::Hardened(index),
            ],
        )
    }

    /// Returns the type of the key at the end of the path.
    pub fn key_type(&self) -> HardenedKeyType {
        self.key_type
    }

    /// Returns the path. It names a node of the hardened tree, not of the BIP32 tree.
    pub fn path(&self) -> &DerivationPath {
        &self.path
    }

    fn under<const N: usize, const M: usize>(
        root: IndexConstPath<N>,
        key_type: HardenedKeyType,
        children: [ChildNumber; M],
    ) -> Self {
        Self {
            key_type,
            path: DerivationPath::from(root).extend(children),
        }
    }
}

/// The key type level of the P-384 tree's paths: Dash Platform's number for `ECDSA_P384`, which
/// is provisional until Platform adds the key type.
const ECDSA_P384_KEY_TYPE: ChildNumber = ChildNumber::Hardened(ChildIndex::new_const(10));

/// The path of a key in the Dash P-384 tree. No DIP defines these layouts yet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct P384KeyPath(DerivationPath);

impl P384KeyPath {
    /// Returns `m/9'/coin_type'/5'/0'/10'/identity_index'/key_index'` in the P-384 tree.
    pub fn identity_authentication(
        network: Network,
        identity_index: ChildIndex,
        key_index: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => IDENTITY_AUTHENTICATION_PATH_MAINNET,
            _ => IDENTITY_AUTHENTICATION_PATH_TESTNET,
        };
        Self(DerivationPath::from(root).extend([
            ECDSA_P384_KEY_TYPE,
            ChildNumber::Hardened(identity_index),
            ChildNumber::Hardened(key_index),
        ]))
    }

    /// Returns `m/9'/coin_type'/17'/account'/key_class'/10'` in the P-384 tree. The address keys
    /// are its non-hardened children, so its extended public key derives the addresses.
    pub fn platform_payment_account(
        network: Network,
        account: ChildIndex,
        key_class: ChildIndex,
    ) -> Self {
        let root = match network {
            Network::Mainnet => PLATFORM_PAYMENT_ROOT_PATH_MAINNET,
            _ => PLATFORM_PAYMENT_ROOT_PATH_TESTNET,
        };
        Self(DerivationPath::from(root).extend([
            ChildNumber::Hardened(account),
            ChildNumber::Hardened(key_class),
            ECDSA_P384_KEY_TYPE,
        ]))
    }

    /// Returns `m/9'/coin_type'/15'/account'/10'/user_identity_id/friend_identity_id` in the P-384
    /// tree, the ids being non-hardened 256-bit children. The contact gets its extended public key
    /// and derives our addresses as its non-hardened children.
    pub fn dashpay_receiving_funds(
        network: Network,
        account: ChildIndex,
        user_identity_id: [u8; 32],
        friend_identity_id: [u8; 32],
    ) -> Self {
        let root = match network {
            Network::Mainnet => DASHPAY_ROOT_PATH_MAINNET,
            _ => DASHPAY_ROOT_PATH_TESTNET,
        };
        Self(DerivationPath::from(root).extend([
            ChildNumber::Hardened(account),
            ECDSA_P384_KEY_TYPE,
            ChildNumber::Normal256(user_identity_id),
            ChildNumber::Normal256(friend_identity_id),
        ]))
    }

    /// Returns the path. It names a node of the P-384 tree, not of the BIP32 tree.
    pub fn path(&self) -> &DerivationPath {
        &self.0
    }
}

impl DerivationPath {
    pub fn bip_44_account(network: Network, account: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => DASH_BIP44_PATH_MAINNET,
            _ => DASH_BIP44_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(account)])
    }
    pub fn bip_44_payment_path(
        network: Network,
        account: ChildIndex,
        change: bool,
        address_index: ChildIndex,
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => DASH_BIP44_PATH_MAINNET,
            _ => DASH_BIP44_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([
            ChildNumber::Hardened(account),
            ChildNumber::Normal(ChildIndex::new_const(change as u32)),
            ChildNumber::Normal(address_index),
        ])
    }
    pub fn coinjoin_path(network: Network, account: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => COINJOIN_PATH_MAINNET,
            _ => COINJOIN_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(account)])
    }

    /// This might have been used in the past
    pub fn identity_registration_path_child_non_hardened(
        network: Network,
        index: ChildIndex,
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => IDENTITY_REGISTRATION_PATH_MAINNET,
            _ => IDENTITY_REGISTRATION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Normal(index)])
    }

    pub fn identity_registration_path(network: Network, index: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => IDENTITY_REGISTRATION_PATH_MAINNET,
            _ => IDENTITY_REGISTRATION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(index)])
    }

    pub fn identity_top_up_path(
        network: Network,
        identity_index: ChildIndex,
        top_up_index: ChildIndex,
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => IDENTITY_TOPUP_PATH_MAINNET,
            _ => IDENTITY_TOPUP_PATH_TESTNET,
        }
        .into();
        root_derivation_path
            .extend([ChildNumber::Hardened(identity_index), ChildNumber::Normal(top_up_index)])
    }

    pub fn identity_invitation_path(network: Network, index: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => IDENTITY_INVITATION_PATH_MAINNET,
            _ => IDENTITY_INVITATION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(index)])
    }

    pub fn asset_lock_address_top_up_path(network: Network, index: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => ASSET_LOCK_ADDRESS_TOPUP_PATH_MAINNET,
            _ => ASSET_LOCK_ADDRESS_TOPUP_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(index)])
    }

    pub fn asset_lock_shielded_address_top_up_path(network: Network, index: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => ASSET_LOCK_SHIELDED_ADDRESS_TOPUP_PATH_MAINNET,
            _ => ASSET_LOCK_SHIELDED_ADDRESS_TOPUP_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(index)])
    }

    pub fn identity_authentication_path(
        network: Network,
        key_type: KeyDerivationType,
        identity_index: ChildIndex,
        key_index: ChildIndex,
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => IDENTITY_AUTHENTICATION_PATH_MAINNET,
            _ => IDENTITY_AUTHENTICATION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([
            ChildNumber::Hardened(ChildIndex::new_const(key_type.into())),
            ChildNumber::Hardened(identity_index),
            ChildNumber::Hardened(key_index),
        ])
    }

    /// DIP-13 application session authentication key path,
    /// `m/9'/coin_type'/5'/6'/0'/identity_id'/request_id'`. The identity id and request id are
    /// DIP-14 256-bit hardened children. Of the BIP32 style derivations only secp256k1 defines
    /// them, so the key type level is always ECDSA (`0'`). The key types of [`HardenedKeyType`]
    /// use [`HardenedKeyPath::application_session_authentication`].
    pub fn application_session_authentication_path(
        network: Network,
        identity_id: [u8; 32],
        request_id: [u8; 32],
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => APPLICATION_SESSION_AUTHENTICATION_PATH_MAINNET,
            _ => APPLICATION_SESSION_AUTHENTICATION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([
            ChildNumber::Hardened(ChildIndex::new_const(KeyDerivationType::ECDSA.into())),
            ChildNumber::Hardened256(identity_id),
            ChildNumber::Hardened256(request_id),
        ])
    }

    /// DIP-13 application encryption key path,
    /// `m/9'/coin_type'/5'/7'/0'/identity_id'/contract_id'/key_purpose'/rotation'`. The identity
    /// id and contract id are DIP-14 256-bit hardened children. Of the BIP32 style derivations
    /// only secp256k1 defines them, so the key type level is always ECDSA (`0'`). The key types
    /// of [`HardenedKeyType`] use [`HardenedKeyPath::application_encryption`].
    /// `rotation` is the hardened 31-bit rotation level, starting at `0`, that lets an identity
    /// replace its encryption key for a contract.
    pub fn application_encryption_path(
        network: Network,
        identity_id: [u8; 32],
        contract_id: [u8; 32],
        key_purpose: ApplicationKeyPurpose,
        rotation: ChildIndex,
    ) -> Self {
        Self::application_encryption_path_without_rotation(
            network,
            identity_id,
            contract_id,
            key_purpose,
        )
        .extend([ChildNumber::Hardened(rotation)])
    }

    /// The pre-DIP application encryption key path without a rotation level,
    /// `m/9'/coin_type'/5'/7'/0'/identity_id'/contract_id'/key_purpose'`.
    ///
    /// This is the layout wallets used before DIP-13 added the rotation level. Wallets derive it
    /// only to recognise encryption keys registered under it on testnet or devnet; new keys must
    /// use [`Self::application_encryption_path`]. The rotation paths are hardened children of
    /// this one, so their keys differ from the key at this path.
    pub fn application_encryption_path_without_rotation(
        network: Network,
        identity_id: [u8; 32],
        contract_id: [u8; 32],
        key_purpose: ApplicationKeyPurpose,
    ) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => APPLICATION_ENCRYPTION_PATH_MAINNET,
            _ => APPLICATION_ENCRYPTION_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([
            ChildNumber::Hardened(ChildIndex::new_const(KeyDerivationType::ECDSA.into())),
            ChildNumber::Hardened256(identity_id),
            ChildNumber::Hardened256(contract_id),
            ChildNumber::Hardened(ChildIndex::new_const(key_purpose.into())),
        ])
    }

    /// Returns the DIP-13 key exchange sender recovery path,
    /// `m/9'/coin_type'/5'/8'/identity_index'`.
    pub fn key_exchange_sender_recovery_path(network: Network, identity_index: ChildIndex) -> Self {
        let root_derivation_path: DerivationPath = match network {
            Network::Mainnet => KEY_EXCHANGE_SENDER_RECOVERY_PATH_MAINNET,
            _ => KEY_EXCHANGE_SENDER_RECOVERY_PATH_TESTNET,
        }
        .into();
        root_derivation_path.extend([ChildNumber::Hardened(identity_index)])
    }
}
