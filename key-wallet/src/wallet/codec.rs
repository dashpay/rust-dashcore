//! Hand-written bincode codec for [`Wallet`] and [`WalletType`].
//!
//! The bytes are identical to what `derive(Encode, Decode)` produced (pinned by the
//! `wallet_layout_v0` goldens), but each `WalletType` variant has an explicit tag,
//! so declaration order or a `cfg`-gated variant can never shift one.
//!
//! Two forms share the tags:
//! - the **legacy** form (`Encode`/`Decode` on `Wallet` and `WalletType`, as
//!   `bincode::encode_to_vec` uses them and `Wallet::backup` once did) knows tags 0–4 only. Its
//!   encoder refuses a later wallet type and its decoder rejects tags 5–7 like any
//!   unknown tag, in every build. Which accounts it has a place for depends on the features of
//!   the build; [`LegacyWallet`] reads those of any build;
//! - the **envelope** form ([`EnvelopeCore`], the core section of the versioned
//!   wallet file, `wallet/file.rs`) also knows tags 5 to 7. Its accounts have one layout in
//!   every build, whatever features it has ([`OtherKeys`]).
//!
//! `BorrowDecode` of these goes through `Decode`: no field borrows from the input, and every
//! field's two impls decode the same bytes the same way. [`PublicEntry`] only borrows, so a
//! length beyond the input fails before anything is allocated.

use bincode::de::read::Reader;
use bincode::de::{BorrowDecoder, Decoder};
use bincode::enc::Encoder;
use bincode::error::{AllowedEnumVariants, DecodeError, EncodeError};
use bincode::{BorrowDecode, Decode, Encode};
use dashcore::{PublicKey, ScriptBuf};
use zeroize::Zeroizing;

use super::encrypted::{EncryptedWallet, SecretKind};
use super::imported::{ImportBirth, ImportedEntry, ImportedKeys, ImportedKind};
use super::root_extended_keys::RootExtendedPubKey;
use super::{Wallet, WalletType};
use crate::account::AccountCollection;
use crate::crypto::{CryptoError, MasterKeyRecord, RecordKind, SealedRecord};
use crate::mnemonic::{MnemonicCompat, WalletMnemonic};
use crate::secret::Passphrase;
use crate::seed::Seed;

const TAG_MNEMONIC: u32 = 0;
const TAG_SEED: u32 = 1;
const TAG_EXTENDED_PRIV_KEY: u32 = 2;
const TAG_EXTERNAL_SIGNABLE: u32 = 3;
const TAG_WATCH_ONLY: u32 = 4;
const TAG_MNEMONIC_WITH_PASSPHRASE: u32 = 5;
const TAG_SEEDLESS: u32 = 6;
const TAG_ENCRYPTED: u32 = 7;

const LEGACY_TAGS: AllowedEnumVariants = AllowedEnumVariants::Range {
    min: TAG_MNEMONIC,
    max: TAG_WATCH_ONLY,
};

const ENVELOPE_TAGS: AllowedEnumVariants = AllowedEnumVariants::Range {
    min: TAG_MNEMONIC,
    max: TAG_ENCRYPTED,
};

const NEEDS_WALLET_FILE: EncodeError =
    EncodeError::Other("this wallet needs the versioned wallet file (Wallet::to_bytes)");

/// Which tags a codec knows.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Legacy,
    Envelope,
}

/// Whether `wallet` can be written in the legacy form.
fn is_legacy(wallet: &Wallet) -> bool {
    wallet.imported.is_empty() && !wallet.stored_id && is_legacy_type(&wallet.wallet_type)
}

fn is_legacy_type(wallet_type: &WalletType) -> bool {
    match wallet_type {
        WalletType::Mnemonic {
            ..
        }
        | WalletType::Seed {
            ..
        }
        | WalletType::ExtendedPrivKey(_)
        | WalletType::ExternalSignable
        | WalletType::WatchOnly => true,
        WalletType::MnemonicWithPassphrase {
            ..
        }
        | WalletType::Seedless
        | WalletType::Encrypted(_) => false,
    }
}

/// The variant-5 invariants every writer keeps and the reader requires: BIP39 hashes a
/// UTF-8 passphrase (the constructors' rule), and a BIP39 mnemonic with an empty
/// passphrase is variant 0, never 5 (the one canonical form). The message names no
/// secret.
fn check_mnemonic_with_passphrase(
    mnemonic: &WalletMnemonic,
    passphrase: &Passphrase,
) -> Result<(), &'static str> {
    if mnemonic.compat() != MnemonicCompat::Bip39 {
        return Ok(());
    }
    if passphrase.is_empty() {
        return Err("a BIP39 wallet with an empty passphrase is WalletType::Mnemonic");
    }
    if core::str::from_utf8(passphrase.expose()).is_err() {
        return Err("BIP39 wallet passphrase is not valid UTF-8");
    }
    Ok(())
}

fn encode_wallet_type<E: Encoder>(
    wallet_type: &WalletType,
    form: Form,
    encoder: &mut E,
) -> Result<(), EncodeError> {
    if form == Form::Legacy && !is_legacy_type(wallet_type) {
        return Err(NEEDS_WALLET_FILE);
    }
    match wallet_type {
        WalletType::Mnemonic {
            mnemonic,
            root_extended_private_key,
        } => {
            TAG_MNEMONIC.encode(encoder)?;
            mnemonic.encode(encoder)?;
            root_extended_private_key.encode(encoder)
        }
        WalletType::Seed {
            seed,
            root_extended_private_key,
        } => {
            TAG_SEED.encode(encoder)?;
            seed.encode(encoder)?;
            root_extended_private_key.encode(encoder)
        }
        WalletType::ExtendedPrivKey(root_extended_private_key) => {
            TAG_EXTENDED_PRIV_KEY.encode(encoder)?;
            root_extended_private_key.encode(encoder)
        }
        WalletType::ExternalSignable => TAG_EXTERNAL_SIGNABLE.encode(encoder),
        WalletType::WatchOnly => TAG_WATCH_ONLY.encode(encoder),
        WalletType::MnemonicWithPassphrase {
            mnemonic,
            passphrase,
            root_extended_private_key,
        } => {
            check_mnemonic_with_passphrase(mnemonic, passphrase).map_err(EncodeError::Other)?;
            TAG_MNEMONIC_WITH_PASSPHRASE.encode(encoder)?;
            mnemonic.encode(encoder)?;
            passphrase.encode(encoder)?;
            root_extended_private_key.encode(encoder)
        }
        WalletType::Seedless => TAG_SEEDLESS.encode(encoder),
        WalletType::Encrypted(encrypted) => {
            TAG_ENCRYPTED.encode(encoder)?;
            encrypted.master.as_bytes().encode(encoder)?;
            kind_tag(encrypted.kind).encode(encoder)?;
            encrypted.root_xpub.encode(encoder)?;
            encrypted.secret.as_bytes().encode(encoder)
        }
    }
}

/// An encrypted wallet names what it hides by the tag that would have.
fn kind_tag(kind: SecretKind) -> u32 {
    match kind {
        SecretKind::Mnemonic => TAG_MNEMONIC,
        SecretKind::Seed => TAG_SEED,
        SecretKind::ExtendedPrivKey => TAG_EXTENDED_PRIV_KEY,
        SecretKind::MnemonicWithPassphrase => TAG_MNEMONIC_WITH_PASSPHRASE,
        SecretKind::Seedless => TAG_SEEDLESS,
    }
}

fn decode_encrypted<D: Decoder>(decoder: &mut D) -> Result<EncryptedWallet, DecodeError> {
    let refused = |e: CryptoError| DecodeError::OtherString(e.to_string());
    let master = <[u8; MasterKeyRecord::LEN]>::decode(decoder)?;
    let master = MasterKeyRecord::decode(&master).map_err(refused)?;
    let kind = match u32::decode(decoder)? {
        TAG_MNEMONIC => SecretKind::Mnemonic,
        TAG_SEED => SecretKind::Seed,
        TAG_EXTENDED_PRIV_KEY => SecretKind::ExtendedPrivKey,
        TAG_MNEMONIC_WITH_PASSPHRASE => SecretKind::MnemonicWithPassphrase,
        TAG_SEEDLESS => SecretKind::Seedless,
        _ => return Err(refused(CryptoError::UnsupportedFormat)),
    };
    let root_xpub: Option<RootExtendedPubKey> = Decode::decode(decoder)?;
    if root_xpub.is_none() != (kind == SecretKind::Seedless) {
        return Err(refused(CryptoError::Corrupt));
    }
    let len = u64::decode(decoder)?;
    let len = usize::try_from(len).ok().filter(|len| *len <= SealedRecord::MAX_LEN);
    let mut secret = vec![0; len.ok_or_else(|| refused(CryptoError::UnsupportedFormat))?];
    decoder.claim_bytes_read(secret.len())?;
    decoder.reader().read(&mut secret)?;
    let secret = SealedRecord::decode(&secret).map_err(refused)?;
    if secret.kind() != RecordKind::WalletSecret {
        return Err(refused(CryptoError::UnsupportedFormat));
    }
    Ok(EncryptedWallet::locked(master, secret, kind, root_xpub))
}

fn decode_wallet_type<D: Decoder>(form: Form, decoder: &mut D) -> Result<WalletType, DecodeError> {
    Ok(match u32::decode(decoder)? {
        TAG_MNEMONIC => WalletType::Mnemonic {
            mnemonic: Decode::decode(decoder)?,
            root_extended_private_key: Decode::decode(decoder)?,
        },
        TAG_SEED => {
            let seed = Seed::decode(decoder)?;
            WalletType::Seed {
                root_extended_private_key: Decode::decode(decoder)?,
                seed,
            }
        }
        TAG_EXTENDED_PRIV_KEY => WalletType::ExtendedPrivKey(Decode::decode(decoder)?),
        TAG_EXTERNAL_SIGNABLE => WalletType::ExternalSignable,
        TAG_WATCH_ONLY => WalletType::WatchOnly,
        TAG_MNEMONIC_WITH_PASSPHRASE if form == Form::Envelope => {
            let mnemonic: WalletMnemonic = Decode::decode(decoder)?;
            let passphrase: Passphrase = Decode::decode(decoder)?;
            check_mnemonic_with_passphrase(&mnemonic, &passphrase)
                .map_err(|e| DecodeError::OtherString(e.into()))?;
            WalletType::MnemonicWithPassphrase {
                mnemonic,
                passphrase,
                root_extended_private_key: Decode::decode(decoder)?,
            }
        }
        TAG_SEEDLESS if form == Form::Envelope => WalletType::Seedless,
        TAG_ENCRYPTED if form == Form::Envelope => {
            WalletType::Encrypted(Box::new(decode_encrypted(decoder)?))
        }
        found => {
            return Err(DecodeError::UnexpectedVariant {
                type_name: "WalletType",
                allowed: match form {
                    Form::Legacy => &LEGACY_TAGS,
                    Form::Envelope => &ENVELOPE_TAGS,
                },
                found,
            })
        }
    })
}

impl Encode for WalletType {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_wallet_type(self, Form::Legacy, encoder)
    }
}

impl<C> Decode<C> for WalletType {
    fn decode<D: Decoder<Context = C>>(decoder: &mut D) -> Result<Self, DecodeError> {
        decode_wallet_type(Form::Legacy, decoder)
    }
}

impl<'de, C> BorrowDecode<'de, C> for WalletType {
    fn borrow_decode<D: BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, DecodeError> {
        Self::decode(decoder)
    }
}

fn encode_wallet<E: Encoder>(
    wallet: &Wallet,
    form: Form,
    encoder: &mut E,
) -> Result<(), EncodeError> {
    if form == Form::Legacy && !is_legacy(wallet) {
        return Err(NEEDS_WALLET_FILE);
    }
    wallet.network.encode(encoder)?;
    wallet.wallet_id.encode(encoder)?;
    encode_wallet_type(&wallet.wallet_type, form, encoder)?;
    match form {
        Form::Legacy => wallet.accounts.encode(encoder),
        Form::Envelope => encode_accounts(&wallet.accounts, encoder),
    }
}

fn decode_wallet<D: Decoder>(
    form: Form,
    decoder: &mut D,
    accounts: impl FnOnce(&mut D) -> Result<AccountCollection, DecodeError>,
) -> Result<Wallet, DecodeError> {
    Ok(Wallet {
        network: Decode::decode(decoder)?,
        wallet_id: Decode::decode(decoder)?,
        wallet_type: decode_wallet_type(form, decoder)?,
        accounts: accounts(decoder)?,
        imported: ImportedKeys::default(),
        stored_id: false,
    })
}

/// Fields in declaration order, as the derive wrote them.
impl Encode for Wallet {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_wallet(self, Form::Legacy, encoder)
    }
}

impl<C> Decode<C> for Wallet {
    fn decode<D: Decoder<Context = C>>(decoder: &mut D) -> Result<Self, DecodeError> {
        decode_wallet(Form::Legacy, decoder, Decode::decode)
    }
}

impl<'de, C> BorrowDecode<'de, C> for Wallet {
    fn borrow_decode<D: BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, DecodeError> {
        Self::decode(decoder)
    }
}

/// The places that a wallet file has for the accounts whose keys are not ECDSA ones. It is written
/// with both. Files of older builds have those of the build's own features.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum OtherKeys {
    Both,
    Bls,
    Eddsa,
    Neither,
}

impl OtherKeys {
    /// The layouts of versioned files, the one that is written first. No program that wrote them was
    /// built with `eddsa` alone: a file of such a build is read if it has no account in that place.
    pub const VERSIONED: [OtherKeys; 3] = [OtherKeys::Both, OtherKeys::Bls, OtherKeys::Neither];

    /// The layouts of files without a version. `the_legacy_reading` takes them in this order.
    pub const LEGACY: [OtherKeys; 4] =
        [OtherKeys::Both, OtherKeys::Bls, OtherKeys::Neither, OtherKeys::Eddsa];
}

/// The error for an account that the build which reads the file cannot have.
pub(super) const NOT_IN_THIS_BUILD: &str = "this build does not have the keys of an account";

/// An account that this build cannot have.
#[cfg(not(all(feature = "bls", feature = "eddsa")))]
const NO_ACCOUNT: Option<()> = None;

#[cfg(not(all(feature = "bls", feature = "eddsa")))]
fn decode_no_account<D: Decoder>(decoder: &mut D) -> Result<(), DecodeError> {
    match Option::<()>::decode(decoder)? {
        None => Ok(()),
        Some(()) => Err(DecodeError::Other(NOT_IN_THIS_BUILD)),
    }
}

fn encode_accounts<E: Encoder>(
    accounts: &AccountCollection,
    encoder: &mut E,
) -> Result<(), EncodeError> {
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
    #[cfg(not(feature = "bls"))]
    let provider_operator_keys = &NO_ACCOUNT;
    #[cfg(not(feature = "eddsa"))]
    let provider_platform_keys = &NO_ACCOUNT;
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

fn decode_accounts<D: Decoder>(
    other_keys: OtherKeys,
    decoder: &mut D,
) -> Result<AccountCollection, DecodeError> {
    let mut accounts = AccountCollection {
        standard_bip44_accounts: Decode::decode(decoder)?,
        standard_bip32_accounts: Decode::decode(decoder)?,
        coinjoin_accounts: Decode::decode(decoder)?,
        identity_registration: Decode::decode(decoder)?,
        identity_topup: Decode::decode(decoder)?,
        identity_topup_not_bound: Decode::decode(decoder)?,
        identity_invitation: Decode::decode(decoder)?,
        asset_lock_address_topup: Decode::decode(decoder)?,
        asset_lock_shielded_address_topup: Decode::decode(decoder)?,
        provider_voting_keys: Decode::decode(decoder)?,
        provider_owner_keys: Decode::decode(decoder)?,
        ..AccountCollection::default()
    };
    if matches!(other_keys, OtherKeys::Both | OtherKeys::Bls) {
        #[cfg(feature = "bls")]
        {
            accounts.provider_operator_keys = Decode::decode(decoder)?;
        }
        #[cfg(not(feature = "bls"))]
        decode_no_account(decoder)?;
    }
    if matches!(other_keys, OtherKeys::Both | OtherKeys::Eddsa) {
        #[cfg(feature = "eddsa")]
        {
            accounts.provider_platform_keys = Decode::decode(decoder)?;
        }
        #[cfg(not(feature = "eddsa"))]
        decode_no_account(decoder)?;
    }
    accounts.dashpay_receival_accounts = Decode::decode(decoder)?;
    accounts.dashpay_external_accounts = Decode::decode(decoder)?;
    accounts.platform_payment_accounts = Decode::decode(decoder)?;
    Ok(accounts)
}

/// The core section of the versioned wallet file: the legacy field layout, with the
/// envelope's wallet-type tags. Imported entries and the stored-ID flag are kept outside it.
/// Encodes a borrowed wallet; decodes into an owned one.
pub(super) struct EnvelopeCore<W>(pub W);

impl Encode for EnvelopeCore<&Wallet> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_wallet(self.0, Form::Envelope, encoder)
    }
}

impl Decode<OtherKeys> for EnvelopeCore<Wallet> {
    fn decode<D: Decoder<Context = OtherKeys>>(decoder: &mut D) -> Result<Self, DecodeError> {
        let other_keys = *decoder.context();
        let accounts = |decoder: &mut D| decode_accounts(other_keys, decoder);
        decode_wallet(Form::Envelope, decoder, accounts).map(EnvelopeCore)
    }
}

/// A wallet in the legacy form, with the places that the context names.
pub(super) struct LegacyWallet(pub Wallet);

impl Decode<OtherKeys> for LegacyWallet {
    fn decode<D: Decoder<Context = OtherKeys>>(decoder: &mut D) -> Result<Self, DecodeError> {
        let other_keys = *decoder.context();
        let accounts = |decoder: &mut D| decode_accounts(other_keys, decoder);
        decode_wallet(Form::Legacy, decoder, accounts).map(LegacyWallet)
    }
}

const TAG_PRIVATE_KEY: u8 = 0;
const TAG_PUBLIC_KEY: u8 = 1;
const TAG_SCRIPT: u8 = 2;
const TAG_P2SH: u8 = 3;

const TAG_GENESIS: u8 = 0;
const TAG_HEIGHT: u8 = 1;
const TAG_TIME: u8 = 2;

/// The public part of an imported entry. Of a key or a redeem script only that is written: the
/// script the entry is stored under follows from it.
pub(super) struct PublicEntry<E>(pub E);

impl Encode for PublicEntry<&ImportedEntry> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let entry = self.0;
        match &entry.kind {
            ImportedKind::PrivateKey {
                pubkey,
                ..
            } => (TAG_PRIVATE_KEY, pubkey.to_bytes()).encode(encoder)?,
            ImportedKind::PublicKey(pubkey) => {
                (TAG_PUBLIC_KEY, pubkey.to_bytes()).encode(encoder)?
            }
            ImportedKind::Script {
                redeem_script: None,
            } => (TAG_SCRIPT, &entry.script_pubkey).encode(encoder)?,
            ImportedKind::Script {
                redeem_script: Some(redeem_script),
            } => (TAG_P2SH, redeem_script).encode(encoder)?,
        }
        entry.label.encode(encoder)?;
        match entry.birth {
            ImportBirth::Genesis => TAG_GENESIS.encode(encoder),
            ImportBirth::Height(height) => (TAG_HEIGHT, height).encode(encoder),
            ImportBirth::Time(time) => (TAG_TIME, time).encode(encoder),
        }
    }
}

/// A key entry decodes with a zero secret key, which the caller replaces.
///
/// Borrows while decoding, so a length beyond the input fails before anything is allocated.
impl<'de, C> BorrowDecode<'de, C> for PublicEntry<ImportedEntry> {
    fn borrow_decode<D: BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, DecodeError> {
        let tag = u8::decode(decoder)?;
        let data = <&[u8]>::borrow_decode(decoder)?;
        let label = Option::<&str>::borrow_decode(decoder)?.map(String::from);
        let birth = match u8::decode(decoder)? {
            TAG_GENESIS => ImportBirth::Genesis,
            TAG_HEIGHT => ImportBirth::Height(Decode::decode(decoder)?),
            TAG_TIME => ImportBirth::Time(Decode::decode(decoder)?),
            _ => return Err(DecodeError::Other("unknown birth of an imported entry")),
        };
        let pubkey = || {
            PublicKey::from_slice(data)
                .ok()
                .filter(|pubkey| pubkey.to_bytes() == data)
                .ok_or(DecodeError::Other("invalid public key of an imported entry"))
        };
        Ok(Self(match tag {
            TAG_PRIVATE_KEY => {
                ImportedEntry::private_key(pubkey()?, Zeroizing::new([0; 32]), label, birth)
            }
            TAG_PUBLIC_KEY => ImportedEntry::public_key(pubkey()?, label, birth),
            TAG_SCRIPT => ImportedEntry::script(ScriptBuf(data.to_vec()), label, birth),
            TAG_P2SH => ImportedEntry::p2sh(ScriptBuf(data.to_vec()), label, birth),
            _ => return Err(DecodeError::Other("unknown kind of an imported entry")),
        }))
    }
}

/// Whether a wallet of this type can hold secret keys: a mnemonic, seed or root key, or only
/// imported ones. Not an encrypted one, whose secret keys are elsewhere.
#[cfg(feature = "encryption")]
pub(crate) fn holds_secret(wallet_type: &WalletType) -> bool {
    match wallet_type {
        WalletType::Mnemonic {
            ..
        }
        | WalletType::MnemonicWithPassphrase {
            ..
        }
        | WalletType::Seed {
            ..
        }
        | WalletType::ExtendedPrivKey(_)
        | WalletType::Seedless => true,
        WalletType::ExternalSignable | WalletType::WatchOnly | WalletType::Encrypted(_) => false,
    }
}

/// The wallet type inside an encrypted wallet's secret record: the envelope's encoding,
/// without the wallet types that can hold no secret key. Encodes a borrowed wallet type; decodes
/// into an owned one.
#[cfg(feature = "encryption")]
pub(crate) struct SecretWalletType<W>(pub W);

#[cfg(feature = "encryption")]
impl Encode for SecretWalletType<&WalletType> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        if !holds_secret(self.0) {
            return Err(EncodeError::Other("this wallet type can hold no secret key"));
        }
        encode_wallet_type(self.0, Form::Envelope, encoder)
    }
}

#[cfg(feature = "encryption")]
impl<C> Decode<C> for SecretWalletType<WalletType> {
    fn decode<D: Decoder<Context = C>>(decoder: &mut D) -> Result<Self, DecodeError> {
        let wallet_type = decode_wallet_type(Form::Envelope, decoder)?;
        if !holds_secret(&wallet_type) {
            return Err(DecodeError::Other("this wallet type can hold no secret key"));
        }
        Ok(Self(wallet_type))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;

    const CONFIG: bincode::config::Configuration = bincode::config::standard();

    /// A keyless wallet whose type tag is `tag`.
    fn wallet_bytes_with_tag(tag: u32) -> Vec<u8> {
        let fields = (Network::Testnet, [7u8; 32], tag, AccountCollection::default());
        bincode::encode_to_vec(fields, CONFIG).unwrap()
    }

    #[test]
    fn keyless_tags_decode() {
        for (tag, watch_only) in [(TAG_EXTERNAL_SIGNABLE, false), (TAG_WATCH_ONLY, true)] {
            let bytes = wallet_bytes_with_tag(tag);
            let (wallet, read): (Wallet, usize) =
                bincode::decode_from_slice(&bytes, CONFIG).unwrap();
            assert_eq!(read, bytes.len());
            assert_eq!(matches!(wallet.wallet_type, WalletType::WatchOnly), watch_only);
            assert_eq!(bincode::encode_to_vec(&wallet, CONFIG).unwrap(), bytes);
        }
    }

    fn assert_bad_tag<T: core::fmt::Debug>(result: Result<T, DecodeError>, tag: u32) {
        assert_bad_tag_in(result, tag, TAG_WATCH_ONLY);
    }

    fn assert_bad_tag_in<T: core::fmt::Debug>(
        result: Result<T, DecodeError>,
        tag: u32,
        expected_max: u32,
    ) {
        match result {
            Err(DecodeError::UnexpectedVariant {
                type_name: "WalletType",
                allowed:
                    AllowedEnumVariants::Range {
                        min: 0,
                        max,
                    },
                found,
            }) => assert_eq!((found, *max), (tag, expected_max)),
            other => panic!("tag {tag}: {other:?}"),
        }
    }

    /// Tags 5–7 are for later wallet types; the legacy decoder refuses
    /// them (and every other unknown tag) through every entry point.
    #[test]
    fn reserved_and_unknown_tags_are_rejected() {
        for tag in [5, 6, 7, 8, 255, u32::MAX] {
            let bytes = wallet_bytes_with_tag(tag);
            assert_bad_tag(bincode::decode_from_slice::<Wallet, _>(&bytes, CONFIG), tag);
            assert_bad_tag(bincode::borrow_decode_from_slice::<Wallet, _>(&bytes, CONFIG), tag);
            let tag_bytes = bincode::encode_to_vec(tag, CONFIG).unwrap();
            assert_bad_tag(bincode::decode_from_slice::<WalletType, _>(&tag_bytes, CONFIG), tag);
            match Wallet::restore(&bytes) {
                Err(crate::Error::Serialization(message)) => {
                    assert!(message.contains(&format!("found: {tag} ")), "tag {tag}: {message}")
                }
                other => panic!("tag {tag}: {:?}", other.map(|_| ())),
            }
        }
    }
}
