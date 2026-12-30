//! The bytes of [`Wallet::backup`].
//!
//! All integers are little-endian:
//!
//! ```text
//! 0xFF "KWW" | version u8 = 1 | flags u8 = 0 | length u32 | wallet | 12 zero bytes
//! ```
//!
//! The wallet is its `bincode` encoding, but with the places of the BLS and the Ed25519 account
//! in every build. The zero bytes are the lengths of three sections that are still empty: the
//! public parts of keys from outside the seed, their secrets, and their encrypted secrets. No flag
//! has a meaning yet.
//!
//! A reader refuses what it doesn't know, so nothing is lost silently, and new kinds of wallets,
//! accounts and sections need no new version. A new kind of account goes to the end of the wallet,
//! and only if there is one. For a kind it doesn't know, a reader gives the error of the decoder.
//!
//! Versions before this format wrote only the `bincode` encoding, which lacks the place of an
//! account when the build lacks its feature. No such file starts with `0xFF`, because its first
//! byte is the network's number.

use core::fmt::Display;
use core::{ptr, result};

use bincode::config::{self, Configuration, Limit, LittleEndian, Varint};
use bincode::de::Decoder;
use bincode::enc::write::SizeWriter;
use bincode::enc::Encoder;
use bincode::error::{DecodeError, EncodeError};
use bincode::{Decode, Encode};

use super::unsupported_accounts::UnsupportedAccounts;
use super::{Wallet, WalletType};
use crate::account::{AccountCollection, AccountType};
use crate::error::{Error, Result};
use crate::Network;

const MAGIC: [u8; 4] = [0xFF, b'K', b'W', b'W'];
const VERSION: u8 = 1;
const RESERVED: [u8; 12] = [0; 12];
/// Magic, version, flags and length.
const HEADER_LEN: usize = MAGIC.len() + 6;

/// The most bytes that lengths in a file may claim, far above any real wallet.
const DECODE_LIMIT: usize = 64 * 1024 * 1024;

#[cfg(not(feature = "bls"))]
const BLS_KEY_LEN: usize = 48;

/// Which of the accounts that need a feature a file has a place for.
#[derive(Clone, Copy)]
struct Places {
    operator_keys: bool,
    platform_keys: bool,
}

impl Places {
    const ALL: Self = Self {
        operator_keys: true,
        platform_keys: true,
    };
}

/// The layouts of builds with neither `bls` nor `eddsa`, one of them, or both. The first that fits
/// is the right one: with a place too few, bytes are left over or accounts are under another type.
/// With a place too many, the entry of a map can pass for an account, because the length of an
/// account's wallet ID is read from the bytes.
const UNVERSIONED: [Places; 4] = [
    Places {
        operator_keys: false,
        platform_keys: false,
    },
    Places {
        operator_keys: false,
        platform_keys: true,
    },
    Places {
        operator_keys: true,
        platform_keys: false,
    },
    Places::ALL,
];

fn refused(reason: impl Display) -> Error {
    Error::Serialization(format!("Failed to restore wallet: {reason}"))
}

pub(super) fn encode(wallet: &Wallet) -> Result<Vec<u8>> {
    let failed = |e| Error::Serialization(format!("Failed to backup wallet: {e}"));
    let wallet = StoredWallet(wallet);
    let mut size = SizeWriter::default();
    bincode::encode_into_writer(&wallet, &mut size, config::standard()).map_err(failed)?;
    let len = u32::try_from(size.bytes_written)
        .map_err(|_| Error::Serialization("Failed to backup wallet: it is too large".into()))?;

    // Sized up front, so that no copy of the secrets is left behind by growing.
    let mut out = Vec::with_capacity(HEADER_LEN + size.bytes_written + RESERVED.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&[VERSION, 0]);
    out.extend_from_slice(&len.to_le_bytes());
    bincode::encode_into_std_write(&wallet, &mut out, config::standard()).map_err(failed)?;
    out.extend_from_slice(&RESERVED);
    Ok(out)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Wallet> {
    match bytes.strip_prefix(&MAGIC) {
        Some(file) => decode_versioned(file),
        None => decode_unversioned(bytes),
    }
}

fn decode_versioned(file: &[u8]) -> Result<Wallet> {
    let truncated = || refused("the file is cut off");
    let (&[version, flags, len @ ..], file) =
        file.split_first_chunk::<6>().ok_or_else(truncated)?;
    if version != VERSION {
        return Err(refused(format!("this version of key-wallet doesn't know format {version}")));
    }
    let len = usize::try_from(u32::from_le_bytes(len)).map_err(refused)?;
    let (wallet, reserved) = file.split_at_checked(len).ok_or_else(truncated)?;
    if reserved.len() < RESERVED.len() {
        return Err(truncated());
    }
    if flags != 0 || reserved != RESERVED {
        return Err(refused("it has data that this version of key-wallet doesn't know"));
    }
    let (root, accounts) = decode_root(wallet)?;
    Ok(root.with(decode_accounts(accounts, Places::ALL)?))
}

fn decode_unversioned(bytes: &[u8]) -> Result<Wallet> {
    let (root, bytes) = decode_root(bytes)?;
    let mut misplaced = false;
    let mut refusal = refused("no layout fits");
    for places in UNVERSIONED {
        match decode_accounts(bytes, places) {
            Ok(accounts) if accounts.are_in_place() => return Ok(root.with(accounts)),
            Ok(_) => misplaced = true,
            Err(error) => refusal = error,
        }
    }
    if misplaced {
        refusal = refused("an account is not under its own type");
    }
    Err(refusal)
}

type Config = Configuration<LittleEndian, Varint, Limit<DECODE_LIMIT>>;

fn decode_root(bytes: &[u8]) -> Result<(StoredRoot, &[u8])> {
    let config: Config = config::standard().with_limit();
    let (root, read) = bincode::decode_from_slice(bytes, config).map_err(refused)?;
    Ok((root, bytes.get(read..).unwrap_or_default()))
}

fn decode_accounts(bytes: &[u8], places: Places) -> Result<StoredAccounts> {
    let config: Config = config::standard().with_limit();
    let (accounts, read) =
        bincode::decode_from_slice_with_context(bytes, config, places).map_err(refused)?;
    if read != bytes.len() {
        return Err(refused("bytes are left over"));
    }
    Ok(accounts)
}

/// Everything of a wallet but its accounts.
#[derive(bincode_derive::Decode)]
struct StoredRoot {
    network: Network,
    wallet_id: [u8; 32],
    wallet_type: WalletType,
}

impl StoredRoot {
    fn with(self, accounts: StoredAccounts) -> Wallet {
        Wallet {
            network: self.network,
            wallet_id: self.wallet_id,
            wallet_type: self.wallet_type,
            accounts: accounts.supported,
            unsupported_accounts: accounts.unsupported,
        }
    }
}

/// Writes a wallet with the places of all accounts.
struct StoredWallet<'a>(&'a Wallet);

impl Encode for StoredWallet<'_> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> result::Result<(), EncodeError> {
        let Wallet {
            network,
            wallet_id,
            wallet_type,
            accounts,
            unsupported_accounts,
        } = self.0;
        (network, wallet_id, wallet_type).encode(encoder)?;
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
        let UnsupportedAccounts {
            #[cfg(not(feature = "bls"))]
                operator_keys: provider_operator_keys,
            #[cfg(not(feature = "eddsa"))]
                platform_keys: provider_platform_keys,
        } = unsupported_accounts;
        standard_bip44_accounts.encode(encoder)?;
        standard_bip32_accounts.encode(encoder)?;
        coinjoin_accounts.encode(encoder)?;
        identity_registration.encode(encoder)?;
        identity_topup.encode(encoder)?;
        identity_topup_not_bound.encode(encoder)?;
        identity_invitation.encode(encoder)?;
        asset_lock_address_topup.encode(encoder)?;
        asset_lock_shielded_address_topup.encode(encoder)?;
        provider_voting_keys.encode(encoder)?;
        provider_owner_keys.encode(encoder)?;
        provider_operator_keys.encode(encoder)?;
        provider_platform_keys.encode(encoder)?;
        dashpay_receival_accounts.encode(encoder)?;
        dashpay_external_accounts.encode(encoder)?;
        platform_payment_accounts.encode(encoder)
    }
}

/// The accounts of a wallet, in the places that the decoder's context names.
#[derive(Default)]
struct StoredAccounts {
    supported: AccountCollection,
    unsupported: UnsupportedAccounts,
}

impl Decode<Places> for StoredAccounts {
    fn decode<D: Decoder<Context = Places>>(decoder: &mut D) -> result::Result<Self, DecodeError> {
        let places = *decoder.context();
        let mut accounts = Self::default();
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
        } = &mut accounts.supported;
        let UnsupportedAccounts {
            #[cfg(not(feature = "bls"))]
                operator_keys: provider_operator_keys,
            #[cfg(not(feature = "eddsa"))]
                platform_keys: provider_platform_keys,
        } = &mut accounts.unsupported;
        *standard_bip44_accounts = Decode::decode(decoder)?;
        *standard_bip32_accounts = Decode::decode(decoder)?;
        *coinjoin_accounts = Decode::decode(decoder)?;
        *identity_registration = Decode::decode(decoder)?;
        *identity_topup = Decode::decode(decoder)?;
        *identity_topup_not_bound = Decode::decode(decoder)?;
        *identity_invitation = Decode::decode(decoder)?;
        *asset_lock_address_topup = Decode::decode(decoder)?;
        *asset_lock_shielded_address_topup = Decode::decode(decoder)?;
        *provider_voting_keys = Decode::decode(decoder)?;
        *provider_owner_keys = Decode::decode(decoder)?;
        if places.operator_keys {
            *provider_operator_keys = Decode::decode(decoder)?;
        }
        #[cfg(not(feature = "bls"))]
        if provider_operator_keys.as_ref().is_some_and(|a| a.public_key.len() != BLS_KEY_LEN) {
            return Err(DecodeError::Other("a BLS key has the wrong length"));
        }
        if places.platform_keys {
            *provider_platform_keys = Decode::decode(decoder)?;
        }
        *dashpay_receival_accounts = Decode::decode(decoder)?;
        *dashpay_external_accounts = Decode::decode(decoder)?;
        *platform_payment_accounts = Decode::decode(decoder)?;
        Ok(accounts)
    }
}

impl StoredAccounts {
    /// Whether the accounts whose places differ between the layouts are where their types belong.
    fn are_in_place(&self) -> bool {
        let accounts = &self.supported;
        #[cfg(feature = "bls")]
        let operator_keys = &accounts.provider_operator_keys;
        #[cfg(not(feature = "bls"))]
        let operator_keys = &self.unsupported.operator_keys;
        #[cfg(feature = "eddsa")]
        let platform_keys = &accounts.provider_platform_keys;
        #[cfg(not(feature = "eddsa"))]
        let platform_keys = &self.unsupported.platform_keys;
        let receival = accounts.dashpay_receival_accounts.values();
        let external = accounts.dashpay_external_accounts.values();
        let platform = accounts.platform_payment_accounts.values();
        receival.chain(external).chain(platform).all(|account| {
            accounts.account_of_type(account.account_type).is_some_and(|own| ptr::eq(own, account))
        }) && operator_keys
            .as_ref()
            .is_none_or(|account| account.account_type == AccountType::ProviderOperatorKeys)
            && platform_keys
                .as_ref()
                .is_none_or(|account| account.account_type == AccountType::ProviderPlatformKeys)
    }
}
