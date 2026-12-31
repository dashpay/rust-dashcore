// Rust Dash Library
// Originally written in 2014 by
//     Andrew Poelstra <apoelstra@wpsoftware.net>
//     For Dash
// Updated for Dash in 2022 by
//     The Dash Core Developers
//
// To the extent possible under law, the author(s) have dedicated all
// copyright and related and neighboring rights to this software to
// the public domain worldwide. This software is distributed without
// any warranty.
//
// You should have received a copy of the CC0 Public Domain Dedication
// along with this software.
// If not, see <http://creativecommons.org/publicdomain/zero/1.0/>.
//

//! Dash addresses.
//!
//! Support for ordinary base58 Dash addresses and private keys, and for the Bech32m
//! addresses of P2MR outputs.
//!
//! # Example: creating a new address from a randomly-generated key pair
//!
//! ```rust
//! # #[cfg(feature = "rand-std")] {
//! use dashcore::ecdsa::EcdsaSecretKey;
//! use dashcore::{Address, PublicKey, Network};
//!
//! // Generate random key pair.
//! let public_key = PublicKey::new(EcdsaSecretKey::generate().public_key());
//!
//! // Generate pay-to-pubkey-hash address.
//! let address = Address::p2pkh(&public_key, Network::Mainnet);
//! # }
//! ```
//!
//! # Note: creating a new address requires the rand-std feature flag
//!
//! ```toml
//! dashcore = { version = "...", features = ["rand-std"] }
//! ```

use core::convert::TryInto;
use core::fmt;
use core::marker::PhantomData;
use core::str::FromStr;

use bech32::primitives::decode::{
    ChecksumError, PaddingError, UncheckedHrpstring, UncheckedHrpstringError,
};
use bech32::{Bech32m, Hrp};
use internals::write_err;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use thiserror::Error as ThisError;

use crate::base58;
use crate::blockdata::constants::MAX_SCRIPT_ELEMENT_SIZE;
use crate::blockdata::script::{Script, ScriptBuf};
use crate::crypto::key::PublicKey;
use crate::hash_types::{PubkeyHash, ScriptHash, ScriptMerkleRoot};
use crate::network::constants::Network;
use crate::prelude::*;

/// The DIP-18 type byte of a P2MR address.
const P2MR_TYPE_BYTE: u8 = 0x30;

/// The longest Bech32m string, in characters.
const MAX_BECH32M_LEN: usize = 90;

/// Why a string under a DIP-18 human-readable part is not Bech32m.
#[derive(Debug, Clone, PartialEq, Eq, ThisError)]
#[non_exhaustive]
pub enum Bech32mError {
    /// A character, the case or the separator is invalid.
    #[error("invalid Bech32m string")]
    Parse(#[source] UncheckedHrpstringError),
    /// The checksum is not a Bech32m checksum of the string.
    #[error("invalid Bech32m checksum")]
    Checksum(#[source] ChecksumError),
    /// The bits after the last byte are five or more, or not zero.
    #[error("invalid Bech32m padding")]
    Padding(#[source] PaddingError),
}

/// Address error.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Error {
    /// Base58 encoding error.
    Base58(base58::DecodeCheckError),
    /// The address version byte was not one we recognise.
    InvalidAddressVersion(u8),
    /// The base58 decoded correctly but the payload was the wrong length.
    InvalidBase58PayloadLength(usize),
    /// Address size more than 520 bytes is not allowed.
    ExcessiveScriptSize,
    /// Script is not a p2pkh, p2sh or p2mr.
    UnrecognizedScript,
    /// Bech32m encoding error.
    Bech32m(Bech32mError),
    /// The Bech32m address is of a type outside Dash Core's ranges, such as a Dash Platform
    /// address, so it names no Core script.
    NonCoreAddressType(u8),
    /// The Bech32m address is of a type reserved for Dash Core that has no script yet.
    ReservedAddressType(u8),
    /// The Bech32m decoded correctly but the payload was the wrong length.
    InvalidBech32mPayloadLength(usize),
    /// Address type is either invalid or not supported in rust-dashcore.
    UnknownAddressType(String),
    /// Address's network differs from required one.
    NetworkValidation {
        /// Network that was required.
        required: Network,
        /// The address itself
        address: Address<NetworkUnchecked>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Error::Base58(ref e) => write_err!(f, "base58 address encoding error"; e),
            Error::InvalidAddressVersion(ref v) => {
                write!(f, "address version {} is invalid for this base58 type", v)
            }
            Error::InvalidBase58PayloadLength(ref l) => {
                write!(f, "length {} invalid for this base58 type", l)
            }
            Error::ExcessiveScriptSize => write!(f, "script size exceed 520 bytes"),
            Error::UnrecognizedScript => write!(f, "script is not a p2pkh, p2sh or p2mr"),
            Error::Bech32m(ref e) => write_err!(f, "bech32m address encoding error"; e),
            Error::NonCoreAddressType(ref t) => {
                write!(f, "address type {:#04x} is not a Dash Core address type", t)
            }
            Error::ReservedAddressType(ref t) => {
                write!(f, "address type {:#04x} is reserved for Dash Core and has no script", t)
            }
            Error::InvalidBech32mPayloadLength(ref l) => {
                write!(f, "length {} invalid for a p2mr address, must be 33", l)
            }
            Error::UnknownAddressType(ref s) => write!(
                f,
                "unknown address type: '{}' is either invalid or not supported in rust-dash",
                s
            ),
            Error::NetworkValidation {
                required,
                ref address,
            } => {
                write!(f, "address ")?;
                address.fmt_internal(f)?; // Using fmt_internal in order to remove the "Address<NetworkUnchecked>(..)" wrapper
                write!(f, " is not valid for the required network {}", required)
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use self::Error::*;

        match self {
            Base58(e) => Some(e),
            Bech32m(e) => Some(e),
            InvalidAddressVersion(_)
            | InvalidBase58PayloadLength(_)
            | ExcessiveScriptSize
            | UnrecognizedScript
            | NonCoreAddressType(_)
            | ReservedAddressType(_)
            | InvalidBech32mPayloadLength(_)
            | UnknownAddressType(_)
            | NetworkValidation {
                ..
            } => None,
        }
    }
}

#[doc(hidden)]
impl From<base58::DecodeCheckError> for Error {
    fn from(e: base58::DecodeCheckError) -> Error {
        Error::Base58(e)
    }
}

#[doc(hidden)]
impl From<Bech32mError> for Error {
    fn from(e: Bech32mError) -> Error {
        Error::Bech32m(e)
    }
}

/// The different types of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[non_exhaustive]
pub enum AddressType {
    /// Pay to pubkey hash.
    P2pkh,
    /// Pay to script hash.
    P2sh,
    /// Pay to Merkle root.
    P2mr,
}

impl fmt::Display for AddressType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match *self {
            AddressType::P2pkh => "p2pkh",
            AddressType::P2sh => "p2sh",
            AddressType::P2mr => "p2mr",
        })
    }
}

impl FromStr for AddressType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "p2pkh" => Ok(AddressType::P2pkh),
            "p2sh" => Ok(AddressType::P2sh),
            "p2mr" => Ok(AddressType::P2mr),
            _ => Err(Error::UnknownAddressType(s.to_owned())),
        }
    }
}

/// The method used to produce an address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Payload {
    /// P2PKH address.
    PubkeyHash(PubkeyHash),
    /// P2SH address.
    ScriptHash(ScriptHash),
    /// P2MR address.
    MerkleRoot(ScriptMerkleRoot),
}

impl Payload {
    pub fn as_pubkey_hash(&self) -> Option<&PubkeyHash> {
        match self {
            Payload::PubkeyHash(pubkey_hash) => Some(pubkey_hash),
            _ => None,
        }
    }
}
impl Payload {
    /// Constructs a [Payload] from an output script (`scriptPubkey`).
    pub fn from_script(script: &Script) -> Result<Payload, Error> {
        Ok(if script.is_p2pkh() {
            let bytes = script.as_bytes()[3..23].try_into().expect("statically 20B long");
            Payload::PubkeyHash(PubkeyHash::from_byte_array(bytes))
        } else if script.is_p2sh() {
            let bytes = script.as_bytes()[2..22].try_into().expect("statically 20B long");
            Payload::ScriptHash(ScriptHash::from_byte_array(bytes))
        } else if script.is_p2mr() {
            let mut root = [0; 32];
            root.copy_from_slice(&script.as_bytes()[2..34]);
            Payload::MerkleRoot(ScriptMerkleRoot::from_byte_array(root))
        } else {
            return Err(Error::UnrecognizedScript);
        })
    }

    /// Generates a script pubkey spending to this [Payload].
    pub fn script_pubkey(&self) -> ScriptBuf {
        match *self {
            Payload::PubkeyHash(ref hash) => ScriptBuf::new_p2pkh(hash),
            Payload::ScriptHash(ref hash) => ScriptBuf::new_p2sh(hash),
            Payload::MerkleRoot(ref root) => ScriptBuf::new_p2mr(root),
        }
    }

    /// Returns true if the address creates a particular script
    /// This function doesn't make any allocations.
    pub fn matches_script_pubkey(&self, script: &Script) -> bool {
        match *self {
            Payload::PubkeyHash(ref hash) if script.is_p2pkh() => {
                &script.as_bytes()[3..23] == <PubkeyHash as AsRef<[u8; 20]>>::as_ref(hash)
            }
            Payload::ScriptHash(ref hash) if script.is_p2sh() => {
                &script.as_bytes()[2..22] == <ScriptHash as AsRef<[u8; 20]>>::as_ref(hash)
            }
            Payload::MerkleRoot(ref root) if script.is_p2mr() => {
                &script.as_bytes()[2..34] == <ScriptMerkleRoot as AsRef<[u8; 32]>>::as_ref(root)
            }
            Payload::PubkeyHash(_) | Payload::ScriptHash(_) | Payload::MerkleRoot(_) => false,
        }
    }

    /// Creates a pay to (compressed) public key hash payload from a public key
    #[inline]
    pub fn p2pkh(pk: &PublicKey) -> Payload {
        Payload::PubkeyHash(pk.pubkey_hash())
    }

    /// Creates a pay to script hash P2SH payload from a script
    #[inline]
    pub fn p2sh(script: &Script) -> Result<Payload, Error> {
        if script.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(Error::ExcessiveScriptSize);
        }
        Ok(Payload::ScriptHash(script.script_hash()))
    }

    /// Returns a byte slice of the inner program of the payload: the hash of a script hash or
    /// pubkey hash, the root of a Merkle root.
    fn inner_prog_as_bytes(&self) -> &[u8] {
        match self {
            Payload::ScriptHash(hash) => hash.as_ref(),
            Payload::PubkeyHash(hash) => hash.as_ref(),
            Payload::MerkleRoot(root) => root.as_ref(),
        }
    }

    /// Decodes the payload of a string under a DIP-18 human-readable part.
    ///
    /// Only type `0x30` with a 32-byte root builds a script. A script built from another type
    /// or length that Dash Core reserves could be spent by anyone.
    fn from_bech32m(s: &str) -> Result<Payload, Error> {
        let checked = UncheckedHrpstring::new(s)
            .map_err(Bech32mError::Parse)?
            .validate_and_remove_checksum::<Bech32m>()
            .map_err(Bech32mError::Checksum)?;
        let mut bytes = checked.byte_iter();
        let type_byte = bytes.next().ok_or(Error::InvalidBech32mPayloadLength(0))?;
        if !matches!(type_byte, 0x30..=0x7f | 0xc0..=0xc7) {
            return Err(Error::NonCoreAddressType(type_byte));
        }
        // The decoder drops the bits after the last byte, so strings that differ only there
        // would otherwise be one address.
        checked.validate_segwit_padding().map_err(Bech32mError::Padding)?;
        if type_byte != P2MR_TYPE_BYTE {
            return Err(Error::ReservedAddressType(type_byte));
        }
        let mut root = [0; 32];
        if bytes.len() != root.len() {
            return Err(Error::InvalidBech32mPayloadLength(bytes.len() + 1));
        }
        root.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
        Ok(Payload::MerkleRoot(ScriptMerkleRoot::from_byte_array(root)))
    }
}

/// A utility struct to encode an address payload with the given parameters.
/// This is a low-level utility struct. Consider using `Address` instead.
pub struct AddressEncoding<'a> {
    /// The address payload to encode.
    pub payload: &'a Payload,
    /// base58 version byte for p2pkh payloads (e.g. 0x00 for "1..." addresses).
    pub p2pkh_prefix: u8,
    /// base58 version byte for p2sh payloads (e.g. 0x05 for "3..." addresses).
    pub p2sh_prefix: u8,
    /// Bech32m human-readable part for p2mr payloads (e.g. "dash" for "dash1x..." addresses).
    pub bech32_hrp: Hrp,
}

impl<'a> fmt::Display for AddressEncoding<'a> {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        match self.payload {
            Payload::PubkeyHash(hash) => {
                let mut prefixed = [0; 21];
                prefixed[0] = self.p2pkh_prefix;
                prefixed[1..].copy_from_slice(&hash[..]);
                fmt.write_str(base58::Base58CkString::encode_unbounded(&prefixed[..]).as_str())
            }
            Payload::ScriptHash(hash) => {
                let mut prefixed = [0; 21];
                prefixed[0] = self.p2sh_prefix;
                prefixed[1..].copy_from_slice(&hash[..]);
                fmt.write_str(base58::Base58CkString::encode_unbounded(&prefixed[..]).as_str())
            }
            Payload::MerkleRoot(root) => {
                let mut prefixed = [0; 33];
                prefixed[0] = P2MR_TYPE_BYTE;
                prefixed[1..].copy_from_slice(&root[..]);
                bech32::encode_lower_to_fmt::<Bech32m, _>(fmt, self.bech32_hrp, &prefixed)
                    .map_err(|_| fmt::Error)
            }
        }
    }
}

mod sealed {
    #[allow(unnameable_types)] // Sealed: consumers must not name or implement it.
    pub trait NetworkValidation {}
    impl NetworkValidation for super::NetworkChecked {}
    impl NetworkValidation for super::NetworkUnchecked {}
}

/// Marker of status of address's network validation. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
pub trait NetworkValidation: sealed::NetworkValidation {
    /// Indicates whether this `NetworkValidation` is `NetworkChecked` or not.
    const IS_CHECKED: bool;
}

/// Marker that address's network has been successfully validated. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkChecked {}

/// Marker that address's network has not yet been validated. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkUnchecked {}

impl NetworkValidation for NetworkChecked {
    const IS_CHECKED: bool = true;
}
impl NetworkValidation for NetworkUnchecked {
    const IS_CHECKED: bool = false;
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum AddressPrefix {
    /// Mainnet: base58 `X`/`7`, Bech32m `dash`.
    Mainnet,
    /// Testnet, devnet and regtest: base58 `y`/`8`, Bech32m `tdash`.
    Testnet,
}

impl AddressPrefix {
    const ALL: [AddressPrefix; 2] = [AddressPrefix::Mainnet, AddressPrefix::Testnet];

    /// A network whose addresses are encoded with this prefix.
    fn network(self) -> Network {
        match self {
            AddressPrefix::Mainnet => Network::Mainnet,
            AddressPrefix::Testnet => Network::Testnet,
        }
    }

    /// Returns the prefix whose Bech32m human-readable part `s` is under, in either case.
    ///
    /// A string too long for Bech32m is under none, so its length alone refuses it.
    fn of_bech32m(s: &str) -> Option<Self> {
        if s.len() > MAX_BECH32M_LEN {
            return None;
        }
        let (hrp, _) = s.rsplit_once('1')?;
        Self::ALL
            .into_iter()
            .find(|prefix| hrp.eq_ignore_ascii_case(prefix.network().addr_params().bech32_hrp))
    }

    /// Determines the prefix an address built for `network` is encoded with.
    fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => AddressPrefix::Mainnet,
            Network::Testnet | Network::Devnet | Network::Regtest => AddressPrefix::Testnet,
        }
    }

    fn is_valid_for_network(self, network: Network) -> bool {
        AddressPrefix::for_network(network) == self
    }
}

/// The inner representation of an address, without the network validation tag.
///
/// An `Address` is composed of a payload and a network. This struct represents the inner
/// representation of an address without the network validation tag, which is used to ensure that
/// addresses are used only on the appropriate network.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AddressInner {
    payload: Payload,
    prefix: AddressPrefix,
}

/// A Dash address.
///
/// ### Parsing addresses
///
/// When parsing string as an address, one has to pay attention to the network, on which the parsed
/// address is supposed to be valid. For the purpose of this validation, `Address` has
/// [`is_valid_for_network`](Address<NetworkUnchecked>::is_valid_for_network) method. In order to provide more safety,
/// enforced by compiler, `Address` also contains a special marker type, which indicates whether network of the parsed
/// address has been checked. This marker type will prevent from calling certain functions unless the network
/// verification has been successfully completed.
///
/// The result of parsing an address is `Address<NetworkUnchecked>` suggesting that network of the parsed address
/// has not yet been verified. To perform this verification, method [`require_network`](Address<NetworkUnchecked>::require_network)
/// can be called, providing network on which the address is supposed to be valid. If the verification succeeds,
/// `Address<NetworkChecked>` is returned.
///
/// The types `Address` and `Address<NetworkChecked>` are synonymous, i. e. they can be used interchangeably.
///
/// ```rust
/// use std::str::FromStr;
/// use dashcore::{Address, Network};
/// use dashcore::address::{NetworkUnchecked, NetworkChecked};
///
/// // variant 1
/// let address: Address<NetworkUnchecked> = "XxMZ412shTuxDKUBdNfxMeLr4KhtfJjRv5".parse().unwrap();
/// let address: Address<NetworkChecked> = address.require_network(Network::Mainnet).unwrap();
///
/// // variant 2
/// let address: Address = Address::from_str("XxMZ412shTuxDKUBdNfxMeLr4KhtfJjRv5").unwrap()
///                .require_network(Network::Mainnet).unwrap();
///
/// // variant 3
/// let address: Address<NetworkChecked> = "XxMZ412shTuxDKUBdNfxMeLr4KhtfJjRv5".parse::<Address<_>>()
///                .unwrap().require_network(Network::Mainnet).unwrap();
/// ```
///
/// ### Formatting addresses
///
/// To format address into its textual representation, both `Debug` (for usage in programmer-facing,
/// debugging context) and `Display` (for user-facing output) can be used, with the following caveats:
///
/// 1. `Display` is implemented only for `Address<NetworkChecked>`:
///
/// ```
/// # use std::str::FromStr;
/// # use dashcore::address::{Address, NetworkChecked};
/// let address: Address<NetworkChecked> = Address::from_str("XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A")
///                .unwrap().assume_checked();
/// assert_eq!(address.to_string(), "XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A");
/// ```
///
/// ```ignore
/// # use std::str::FromStr;
/// # use dashcore::address::{Address, NetworkChecked};
/// use dashcore::Address;
/// use dashcore::address::NetworkUnchecked;
/// let address: Address<NetworkUnchecked> = Address::from_str("XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A")
///                .unwrap();
/// let s = address.to_string(); // does not compile
/// ```
///
/// 2. `Debug` on `Address<NetworkUnchecked>` does not produce clean address but address wrapped by
///    an indicator that its network has not been checked. This is to encourage programmer to properly
///    check the network and use `Display` in user-facing context.
///
/// ```
/// # use std::str::FromStr;
/// # use dashcore::address::{Address, NetworkUnchecked};
/// let address: Address<NetworkUnchecked> = Address::from_str("XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A")
///                .unwrap();
/// assert_eq!(format!("{:?}", address), "Address<NetworkUnchecked>(XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A)");
/// ```
///
/// ```
/// # use std::str::FromStr;
/// # use dashcore::address::{Address, NetworkChecked};
/// let address: Address<NetworkChecked> = Address::from_str("XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A")
///                .unwrap().assume_checked();
/// assert_eq!(format!("{:?}", address), "XbPsX3CJbEaeNUXMpn29CNbQhTy6q6hf4A");
/// ```
///
/// ### Relevant BIPs
///
/// * [BIP13 - Address Format for pay-to-script-hash](https://github.com/bitcoin/bips/blob/master/bip-0013.mediawiki)
/// * [BIP16 - Pay to Script Hash](https://github.com/bitcoin/bips/blob/master/bip-0016.mediawiki)
/// * [DIP18 - Dash Platform Payment Address Encodings](https://github.com/dashpay/dips/blob/master/dip-0018.md),
///   whose Bech32m layout and human-readable parts a P2MR address uses with type byte `0x30`
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
///
/// The `#[repr(transparent)]` attribute is used to guarantee that the layout of the
/// `Address` struct is the same as the layout of the `AddressInner` struct. This attribute is
/// an implementation detail and users should not rely on it in their code.
///
#[repr(transparent)]
pub struct Address<V = NetworkChecked>(AddressInner, PhantomData<V>)
where
    V: NetworkValidation;

#[cfg(feature = "serde")]
struct DisplayUnchecked<'a>(&'a Address<NetworkUnchecked>);

#[cfg(feature = "serde")]
impl fmt::Display for DisplayUnchecked<'_> {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt_internal(fmt)
    }
}

#[cfg(feature = "serde")]
crate::serde_utils::serde_string_serialize_impl!(Address, "a Dash address");

#[cfg(feature = "serde")]
crate::serde_utils::serde_string_deserialize_impl!(Address<NetworkUnchecked>, "a Dash address");

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Address<NetworkChecked> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use core::str::FromStr;
        use serde::de::Error;

        let s = String::deserialize(deserializer)?;
        let addr_unchecked = Address::<NetworkUnchecked>::from_str(&s).map_err(D::Error::custom)?;

        // `NetworkChecked` only encodes that the caller has accepted the
        // address's network — the raw bytes don't carry the network
        // themselves. We can't validate the network from the string alone,
        // and historically this impl hardcoded `Network::Mainnet` which
        // silently broke every testnet/regtest/devnet round-trip. The
        // native bincode `Decode` impl for `Address` (below) already uses
        // `assume_checked()`; align serde with the same behavior so the
        // two serialization paths agree. Callers that need network
        // validation should deserialize as `Address<NetworkUnchecked>`
        // and call `require_network` explicitly.
        Ok(addr_unchecked.assume_checked())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Address<NetworkUnchecked> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&DisplayUnchecked(self))
    }
}

#[cfg(feature = "bincode")]
impl bincode::Encode for Address {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        self.to_string().encode(encoder)
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for Address {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        use core::str::FromStr;
        let s = String::decode(decoder)?;
        Address::from_str(&s)
            .map_err(|e| bincode::error::DecodeError::OtherString(e.to_string()))
            .map(|a| a.assume_checked())
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for Address {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        use core::str::FromStr;
        let s = String::borrow_decode(decoder)?;
        Address::from_str(&s)
            .map_err(|e| bincode::error::DecodeError::OtherString(e.to_string()))
            .map(|a| a.assume_checked())
    }
}

#[cfg(feature = "bincode")]
impl bincode::Encode for AddressType {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        (*self as u8).encode(encoder)
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for AddressType {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        let val = u8::decode(decoder)?;
        match val {
            0 => Ok(AddressType::P2pkh),
            1 => Ok(AddressType::P2sh),
            2 => Ok(AddressType::P2mr),
            _ => Err(bincode::error::DecodeError::OtherString("invalid address type".to_string())),
        }
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for AddressType {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        let val = u8::borrow_decode(decoder)?;
        match val {
            0 => Ok(AddressType::P2pkh),
            1 => Ok(AddressType::P2sh),
            2 => Ok(AddressType::P2mr),
            _ => Err(bincode::error::DecodeError::OtherString("invalid address type".to_string())),
        }
    }
}

/// Methods on [`Address`] that can be called on both `Address<NetworkChecked>` and
/// `Address<NetworkUnchecked>`.
impl<V: NetworkValidation> Address<V> {
    /// Returns a reference to the payload of this address.
    pub fn payload(&self) -> &Payload {
        &self.0.payload
    }

    /// Returns a reference to the unchecked address, which is dangerous to use if the address
    /// is invalid in the context of `NetworkUnchecked`.
    pub fn as_unchecked(&self) -> &Address<NetworkUnchecked> {
        unsafe { &*(self as *const Address<V> as *const Address<NetworkUnchecked>) }
    }

    /// Gets the address type of the address.
    ///
    /// This method is publicly available as [`address_type`](Address<NetworkChecked>::address_type)
    /// on `Address<NetworkChecked>` but internally can be called on `Address<NetworkUnchecked>` as
    /// `address_type_internal`.
    ///
    /// # Returns
    /// None if unknown.
    fn address_type_internal(&self) -> Option<AddressType> {
        match self.payload() {
            Payload::PubkeyHash(_) => Some(AddressType::P2pkh),
            Payload::ScriptHash(_) => Some(AddressType::P2sh),
            Payload::MerkleRoot(_) => Some(AddressType::P2mr),
        }
    }

    /// Format the address for the usage by `Debug` and `Display` implementations.
    fn fmt_internal(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        let addr_params = self.0.prefix.network().addr_params();
        let encoding = AddressEncoding {
            payload: self.payload(),
            p2pkh_prefix: addr_params.pubkey_addr,
            p2sh_prefix: addr_params.script_addr,
            bech32_hrp: Hrp::parse_unchecked(addr_params.bech32_hrp),
        };

        use fmt::Display;

        encoding.fmt(fmt)
    }

    /// Create new address from given components, inferring the network validation
    /// marker type of the address.
    #[inline]
    pub fn new(network: Network, payload: Payload) -> Self {
        let prefix = AddressPrefix::for_network(network);

        Self(
            AddressInner {
                prefix,
                payload,
            },
            PhantomData,
        )
    }
}

/// Methods and functions that can be called only on `Address<NetworkChecked>`.
impl Address {
    /// Creates a pay to (compressed) public key hash address from a public key.
    ///
    /// This is the standard address type for Dash.
    #[inline]
    pub fn p2pkh(pk: &PublicKey, network: Network) -> Address {
        Address::new(network, Payload::p2pkh(pk))
    }

    /// Creates a pay to script hash P2SH address from a script.
    ///
    /// This address type was introduced with BIP16 and is the popular type to implement multi-sig
    /// these days.
    #[inline]
    pub fn p2sh(script: &Script, network: Network) -> Result<Address, Error> {
        Ok(Address::new(network, Payload::p2sh(script)?))
    }

    /// Creates a pay to Merkle root address from the root of a script tree.
    ///
    /// Until post-quantum outputs are active on the chain, anyone can spend such an output.
    #[inline]
    pub fn p2mr(merkle_root: ScriptMerkleRoot, network: Network) -> Address {
        Address::new(network, Payload::MerkleRoot(merkle_root))
    }

    /// Gets the address type of the address.
    ///
    /// A type says what the address is, not that it is standard to pay or spend:
    /// see [`is_spend_standard`](Self::is_spend_standard).
    ///
    /// # Returns
    /// None if unknown.
    #[inline]
    pub fn address_type(&self) -> Option<AddressType> {
        self.address_type_internal()
    }

    /// Checks whether or not the address is following Dash standardness rules when
    /// *spending* from this address.
    ///
    /// <details>
    /// <summary>Spending Standardness</summary>
    ///
    /// For forward compatibility, the senders must send to any [`Address`]. Receivers
    /// can use this method to check whether or not they can spend from this address.
    /// </details>
    ///
    /// P2MR is the exception: it is not standard, and a sender must not pay it yet. No
    /// network has activated post-quantum outputs, and until one does anyone can spend them.
    pub fn is_spend_standard(&self) -> bool {
        matches!(self.address_type(), Some(AddressType::P2pkh | AddressType::P2sh))
    }

    /// Checks whether or not the address is following Dash standardness rules.
    #[deprecated(since = "0.30.0", note = "Use Address::is_spend_standard instead")]
    pub fn is_standard(&self) -> bool {
        self.is_spend_standard()
    }

    /// Constructs an [`Address`] from an output script (`scriptPubkey`).
    pub fn from_script(script: &ScriptBuf, network: Network) -> Result<Address, Error> {
        Ok(Address::new(network, Payload::from_script(script)?))
    }

    /// Generates a script pubkey spending to this address.
    pub fn script_pubkey(&self) -> ScriptBuf {
        self.payload().script_pubkey()
    }

    /// Creates a URI string *dashcore:address* optimized to be encoded in QR codes.
    ///
    /// The schema is lowercase and the address is left mixed case.
    ///
    /// Quoting BIP 173 "inside QR codes uppercase SHOULD be used, as those permit the use of
    /// alphanumeric mode, which is 45% more compact than the normal byte mode."
    ///
    /// Note however that despite BIP21 explicitly stating that the `dashcore:` prefix should be
    /// parsed as case-insensitive many wallets got this wrong and don't parse correctly.
    /// [See compatibility table.](https://github.com/btcpayserver/btcpayserver/issues/2110)
    ///
    /// If you want to avoid allocation you can use alternate display instead:
    /// ```
    /// # use core::fmt::Write;
    /// # const ADDRESS: &str = "Xxb77sLZJZMUeYdf3TpWNoRFgEvjQkoi2q";
    /// # let address = ADDRESS.parse::<dashcore::Address<_>>().unwrap().assume_checked();
    /// # let mut writer = String::new();
    /// # // magic trick to make error handling look better
    /// # (|| -> Result<(), core::fmt::Error> {
    ///
    /// write!(writer, "{:#}", address)?;
    ///
    /// # Ok(())
    /// # })().unwrap();
    /// # assert_eq!(writer, ADDRESS);
    /// ```
    pub fn to_qr_uri(&self) -> String {
        format!("dash:{:#}", self)
    }

    /// Returns true if the given pubkey is directly related to the address payload.
    ///
    /// This is determined by directly comparing the address payload with the
    /// hash of the given public key.
    pub fn is_related_to_pubkey(&self, pubkey: &PublicKey) -> bool {
        let pubkey_hash = pubkey.pubkey_hash();
        let payload = self.payload().inner_prog_as_bytes();
        *pubkey_hash.as_byte_array() == *payload
    }

    /// Returns true if the address creates a particular script
    /// This function doesn't make any allocations.
    pub fn matches_script_pubkey(&self, script_pubkey: &Script) -> bool {
        self.payload().matches_script_pubkey(script_pubkey)
    }
}

/// Methods that can be called only on `Address<NetworkUnchecked>`.
impl Address<NetworkUnchecked> {
    /// Returns a reference to the checked address.
    /// This function is dangerous in case the address is not a valid checked address.
    pub fn assume_checked_ref(&self) -> &Address {
        unsafe { &*(self as *const Address<NetworkUnchecked> as *const Address) }
    }
    /// Parsed addresses do not always have *one* network. The problem is that legacy testnet,
    /// regtest and devnet addresses use the same prefix instead of multiple different ones. When
    /// parsing, such addresses are always assumed to be testnet addresses. So if one wants to
    /// check if an address belongs to a certain network a simple comparison is not enough
    /// anymore. Instead this function can be used.
    ///
    /// ```rust
    /// use dashcore::{Address, Network};
    /// use dashcore::address::NetworkUnchecked;
    ///
    /// let address: Address<NetworkUnchecked> = "yiLAa2hfeevAiiDn2wf4rXCPC9Frf3TQcE".parse().unwrap();
    /// assert!(address.is_valid_for_network(Network::Testnet));
    /// assert!(address.is_valid_for_network(Network::Regtest));
    /// assert!(address.is_valid_for_network(Network::Devnet));
    ///
    /// assert_eq!(address.is_valid_for_network(Network::Mainnet), false);
    ///
    /// let address: Address<NetworkUnchecked> = "Xs6U2uPMzn4zyfTtEkDgXMFGm39RP1F7mv".parse().unwrap();
    /// assert!(address.is_valid_for_network(Network::Mainnet));
    /// assert_eq!(address.is_valid_for_network(Network::Testnet), false);
    /// ```
    pub fn is_valid_for_network(&self, network: Network) -> bool {
        self.0.prefix.is_valid_for_network(network)
    }

    /// Checks whether network of this address is as required.
    ///
    /// For details about this mechanism, see section [*Parsing addresses*](Address#parsing-addresses)
    /// on [`Address`].
    #[inline]
    pub fn require_network(self, required: Network) -> Result<Address, Error> {
        if self.is_valid_for_network(required) {
            Ok(self.assume_checked())
        } else {
            Err(Error::NetworkValidation {
                required,
                address: self,
            })
        }
    }

    /// Marks, without any additional checks, network of this address as checked.
    ///
    /// Improper use of this method may lead to loss of funds. Reader will most likely prefer
    /// [`require_network`](Address<NetworkUnchecked>::require_network) as a safe variant.
    /// For details about this mechanism, see section [*Parsing addresses*](Address#parsing-addresses)
    /// on [`Address`].
    #[inline]
    pub fn assume_checked(self) -> Address {
        Address(self.0, PhantomData)
    }

    /// Returns the payload as a vector.
    pub fn payload_to_vec(&self) -> Vec<u8> {
        self.0.payload.inner_prog_as_bytes().to_vec()
    }
}

// For NetworkUnchecked , it compare Addresses and if network and payload matches then return true.
impl PartialEq<Address<NetworkUnchecked>> for Address {
    fn eq(&self, other: &Address<NetworkUnchecked>) -> bool {
        self.0.prefix == other.0.prefix && self.payload() == other.payload()
    }
}

impl PartialEq<Address> for Address<NetworkUnchecked> {
    fn eq(&self, other: &Address) -> bool {
        other == self
    }
}

impl From<Address> for ScriptBuf {
    fn from(a: Address) -> Self {
        a.script_pubkey()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        self.fmt_internal(fmt)
    }
}

impl<V: NetworkValidation> fmt::Debug for Address<V> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if V::IS_CHECKED {
            self.fmt_internal(f)
        } else {
            write!(f, "Address<NetworkUnchecked>(")?;
            self.fmt_internal(f)?;
            write!(f, ")")
        }
    }
}

/// Address can be parsed only with `NetworkUnchecked`.
impl FromStr for Address<NetworkUnchecked> {
    type Err = Error;

    fn from_str(s: &str) -> Result<Address<NetworkUnchecked>, Error> {
        if let Some(prefix) = AddressPrefix::of_bech32m(s) {
            let payload = Payload::from_bech32m(s)?;
            return Ok(Address(
                AddressInner {
                    payload,
                    prefix,
                },
                PhantomData,
            ));
        }
        if s.len() > 50 {
            return Err(Error::InvalidBase58PayloadLength(s.len() * 11 / 15));
        }
        let data = base58::decode_check(s)?;
        if data.len() != 21 {
            return Err(Error::InvalidBase58PayloadLength(data.len()));
        }

        let main = Network::Mainnet.addr_params();
        let test = Network::Testnet.addr_params();
        let (network, payload) = match data[0] {
            x if x == main.pubkey_addr => {
                (Network::Mainnet, Payload::PubkeyHash(PubkeyHash::from_slice(&data[1..]).unwrap()))
            }
            x if x == main.script_addr => {
                (Network::Mainnet, Payload::ScriptHash(ScriptHash::from_slice(&data[1..]).unwrap()))
            }
            x if x == test.pubkey_addr => {
                (Network::Testnet, Payload::PubkeyHash(PubkeyHash::from_slice(&data[1..]).unwrap()))
            }
            x if x == test.script_addr => {
                (Network::Testnet, Payload::ScriptHash(ScriptHash::from_slice(&data[1..]).unwrap()))
            }
            x => return Err(Error::InvalidAddressVersion(x)),
        };

        Ok(Address::new(network, payload))
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use bech32::Fe32;
    use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
    use test_case::test_case;

    use super::*;
    use crate::Network::{Devnet, Mainnet, Regtest, Testnet};
    use crate::crypto::key::PublicKey;

    fn roundtrips(addr: &Address) {
        assert_eq!(
            Address::from_str(&addr.to_string()).unwrap().assume_checked(),
            *addr,
            "string round-trip failed for {}",
            addr,
        );
        let network = match addr.0.prefix {
            AddressPrefix::Mainnet => Network::Mainnet,
            AddressPrefix::Testnet => Network::Testnet,
        };
        assert_eq!(
            Address::from_script(&addr.script_pubkey(), network).as_ref(),
            Ok(addr),
            "script round-trip failed for {}",
            addr,
        );

        #[cfg(feature = "serde")]
        {
            let ser = serde_json::to_string(addr).expect("failed to serialize address");
            let back: Address<NetworkUnchecked> =
                serde_json::from_str(&ser).expect("failed to deserialize address");
            assert_eq!(back.assume_checked(), *addr, "serde round-trip failed for {}", addr)
        }
    }

    #[test]
    fn test_p2pkh_address_58() {
        let addr = Address::new(
            Mainnet,
            Payload::PubkeyHash("162c5ea71c0b23f5b9022ef047c4a86470a5b070".parse().unwrap()),
        );

        assert_eq!(
            addr.script_pubkey(),
            ScriptBuf::from_hex("76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac").unwrap()
        );
        assert_eq!(&addr.to_string(), "Xci5rLWMqdQDy5uaCDVWEcTi6sfnkmqdUz");
        assert_eq!(addr.address_type(), Some(AddressType::P2pkh));
        roundtrips(&addr);
    }

    #[test]
    fn test_p2pkh_from_key() {
        let key = "048d5141948c1702e8c95f438815794b87f706a8d4cd2bffad1dc1570971032c9b6042a0431ded2478b5c9cf2d81c124a5e57347a3c63ef0e7716cf54d613ba183".parse::<PublicKey>().unwrap();
        let addr = Address::p2pkh(&key, Mainnet);
        assert_eq!(&addr.to_string(), "XyzL4FHjYiiQk9uhm6yCM4ewbkboBggYyo");

        let key = "03df154ebfcf29d29cc10d5c2565018bce2d9edbab267c31d2caf44a63056cf99f"
            .parse::<PublicKey>()
            .unwrap();
        let addr = Address::p2pkh(&key, Testnet);
        assert_eq!(&addr.to_string(), "yWZBnVvSxS5xSq27dHVAJpuqbt7vvwGFL1");
        assert_eq!(addr.address_type(), Some(AddressType::P2pkh));
        roundtrips(&addr);
    }

    #[test]
    fn test_p2sh_address_58() {
        let addr = Address::new(
            Mainnet,
            Payload::ScriptHash("162c5ea71c0b23f5b9022ef047c4a86470a5b070".parse().unwrap()),
        );

        assert_eq!(
            addr.script_pubkey(),
            ScriptBuf::from_hex("a914162c5ea71c0b23f5b9022ef047c4a86470a5b07087").unwrap(),
        );
        assert_eq!(&addr.to_string(), "7URtmpd5Eobeu5YNj3WP968WLcDC86Kko6");
        assert_eq!(addr.address_type(), Some(AddressType::P2sh));
        roundtrips(&addr);
    }

    #[test]
    fn test_p2sh_parse() {
        let script = ScriptBuf::from_hex("552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae").unwrap();
        let addr = Address::p2sh(&script, Testnet).unwrap();
        assert_eq!(&addr.to_string(), "8qAmTPBdngNnZ1HoYDMjRWL4JYoF4Kdah4");
        assert_eq!(addr.address_type(), Some(AddressType::P2sh));
        roundtrips(&addr);
    }

    #[test]
    fn test_p2sh_parse_for_large_script() {
        let script = ScriptBuf::from_hex("552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123").unwrap();
        assert_eq!(Address::p2sh(&script, Testnet), Err(Error::ExcessiveScriptSize));
    }

    #[test]
    fn test_address_debug() {
        // This is not really testing output of Debug but the ability and proper functioning
        // of Debug derivation on structs generic in NetworkValidation.
        #[derive(Debug)]
        #[allow(unused)]
        struct Test<V: NetworkValidation> {
            address: Address<V>,
        }

        let addr_str = "7onv7GQcmoxJHdeDzTq2FGD9Q8Do9bxuFD";
        let unchecked = Address::from_str(addr_str).unwrap();

        assert_eq!(
            format!(
                "{:?}",
                Test {
                    address: unchecked.clone()
                }
            ),
            format!("Test {{ address: Address<NetworkUnchecked>({}) }}", addr_str)
        );

        assert_eq!(
            format!(
                "{:?}",
                Test {
                    address: unchecked.assume_checked()
                }
            ),
            format!("Test {{ address: {} }}", addr_str)
        );
    }

    #[test]
    fn test_address_type() {
        let addresses = [
            ("XmzfivrzYQ7B7oBMZKwPRdhjB1iNvX71XZ", Some(AddressType::P2pkh)),
            ("7onv7GQcmoxJHdeDzTq2FGD9Q8Do9bxuFD", Some(AddressType::P2sh)),
        ];
        for (address, expected_type) in &addresses {
            let addr = Address::from_str(address)
                .unwrap()
                .require_network(Network::Mainnet)
                .expect("mainnet");
            assert_eq!(&addr.address_type(), expected_type);
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    #[ignore = "TODO: adjust tests for dash addr"]
    fn test_json_serialize() {
        use serde_json;

        let addr =
            Address::from_str("132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM").unwrap().assume_checked();
        let json = serde_json::to_value(&addr).unwrap();
        assert_eq!(
            json,
            serde_json::Value::String("132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".to_owned())
        );
        let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
        assert_eq!(addr.to_string(), into.to_string());
        assert_eq!(
            into.script_pubkey(),
            ScriptBuf::from_hex("76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac").unwrap()
        );

        let addr =
            Address::from_str("33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k").unwrap().assume_checked();
        let json = serde_json::to_value(&addr).unwrap();
        assert_eq!(
            json,
            serde_json::Value::String("33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k".to_owned())
        );
        let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
        assert_eq!(addr.to_string(), into.to_string());
        assert_eq!(
            into.script_pubkey(),
            ScriptBuf::from_hex("a914162c5ea71c0b23f5b9022ef047c4a86470a5b07087").unwrap()
        );
    }

    #[test]
    fn test_qr_string() {
        for el in
            ["Xxb77sLZJZMUeYdf3TpWNoRFgEvjQkoi2q", "XanpivH7JqvtWsCkjB5vXqoGBhv4XGBRJn"].iter()
        {
            let addr = Address::from_str(el).unwrap().require_network(Mainnet).expect("mainnet");
            assert_eq!(addr.to_qr_uri(), format!("dash:{}", el));
        }
    }

    #[test]
    fn test_valid_networks() {
        let legacy_payload = &[
            Payload::PubkeyHash(PubkeyHash::all_zeros()),
            Payload::ScriptHash(ScriptHash::all_zeros()),
        ];

        const LEGACY_EQUIVALENCE_CLASSES: &[&[Network]] =
            &[&[Network::Mainnet], &[Network::Testnet, Network::Regtest, Network::Devnet]];

        fn test_addr_type(payloads: &[Payload], equivalence_classes: &[&[Network]]) {
            for pl in payloads {
                for addr_net in equivalence_classes.iter().flat_map(|ec| ec.iter()) {
                    for valid_net in equivalence_classes
                        .iter()
                        .filter(|ec| ec.contains(addr_net))
                        .flat_map(|ec| ec.iter())
                    {
                        let addr = Address::new(*addr_net, pl.clone());
                        assert!(addr.is_valid_for_network(*valid_net));
                    }

                    for invalid_net in equivalence_classes
                        .iter()
                        .filter(|ec| !ec.contains(addr_net))
                        .flat_map(|ec| ec.iter())
                    {
                        let addr = Address::new(*addr_net, pl.clone());
                        assert!(!addr.is_valid_for_network(*invalid_net));
                    }
                }
            }
        }

        test_addr_type(legacy_payload, LEGACY_EQUIVALENCE_CLASSES);
    }

    #[test]
    fn test_is_related_to_pubkey_p2pkh() {
        let address_string = "XgjvsEewx8SHii5SFYM856eU2qGrJuZ3AN";
        let address = Address::from_str(address_string)
            .expect("address")
            .require_network(Network::Mainnet)
            .expect("mainnet");

        let pubkey_string = "0370be7922711cf8e19923d40126d1fb1a7300d873019abd58c7984aeff44f8ce4";
        let pubkey = PublicKey::from_str(pubkey_string).expect("pubkey");

        let result = address.is_related_to_pubkey(&pubkey);
        assert!(result);

        let unused_pubkey = PublicKey::from_str(
            "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c",
        )
        .expect("pubkey");
        assert!(!address.is_related_to_pubkey(&unused_pubkey))
    }

    #[test]
    fn test_is_related_to_pubkey_p2pkh_uncompressed_key() {
        let address_string = "Xo6KeXZcaKyZCEMGioNYnsrPskpUZAZFhr";
        let address = Address::from_str(address_string)
            .expect("address")
            .require_network(Network::Mainnet)
            .expect("testnet");

        let pubkey_string = "04e96e22004e3db93530de27ccddfdf1463975d2138ac018fc3e7ba1a2e5e0aad8e424d0b55e2436eb1d0dcd5cb2b8bcc6d53412c22f358de57803a6a655fbbd04";
        let pubkey = PublicKey::from_str(pubkey_string).expect("pubkey");

        let result = address.is_related_to_pubkey(&pubkey);
        assert!(result);

        let unused_pubkey = PublicKey::from_str(
            "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c",
        )
        .expect("pubkey");
        assert!(!address.is_related_to_pubkey(&unused_pubkey))
    }

    #[test_case(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35",
        "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl";
        "counting root"
    )]
    #[test_case(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "dash1xqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqslvm72",
        "tdash1xqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq07ccep";
        "zero root"
    )]
    #[test_case(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "dash1xrllllllllllllllllllllllllllllllllllllllllllllllllll7y4cvuf",
        "tdash1xrllllllllllllllllllllllllllllllllllllllllllllllllll7m5v0mz";
        "ones root"
    )]
    #[test_case(
        "3f8180dc28dbfc8ff9995b8052ba808c3a85b9f8e3053fb8e011ac3c83290749",
        "dash1xqlcrqxu9rdlerlen9dcq546szxr4pdelr3s20acuqg6c0yr9yr5jj0jd38",
        "tdash1xqlcrqxu9rdlerlen9dcq546szxr4pdelr3s20acuqg6c0yr9yr5jdwxwkv";
        "root of a one-leaf tree"
    )]
    #[test_case(
        "e359b5d92990b29500572cad9b78541064b4ba656c89673d728c7b8b8c909fa0",
        "dash1xr34ndwe9xgt99gq2uk2mxmc2sgxfd96v4kgjeeaw2x8hzuvjz06qzed3gd",
        "tdash1xr34ndwe9xgt99gq2uk2mxmc2sgxfd96v4kgjeeaw2x8hzuvjz06qacej0x";
        "root of a two-leaf tree"
    )]
    fn test_p2mr_address(root: &str, mainnet: &str, testnet: &str) {
        let script = ScriptBuf::from_hex(&format!("5220{root}")).unwrap();
        let root = root.parse::<ScriptMerkleRoot>().unwrap();

        for (network, string) in [(Mainnet, mainnet), (Testnet, testnet)] {
            let addr = Address::p2mr(root, network);
            assert_eq!(addr.script_pubkey(), script);
            assert_eq!(addr.to_string(), string);
            assert_eq!(addr.address_type(), Some(AddressType::P2mr));
            assert!(!addr.is_spend_standard());
            assert_eq!(addr.as_unchecked().payload_to_vec(), root.to_byte_array());
            assert_eq!(Address::from_str(&string.to_uppercase()).unwrap().assume_checked(), addr);
            roundtrips(&addr);
        }

        let parsed = Address::from_str(testnet).unwrap();
        assert!([Testnet, Devnet, Regtest].iter().all(|n| parsed.is_valid_for_network(*n)));
        assert!(parsed.require_network(Mainnet).is_err());
        assert!(Address::from_str(mainnet).unwrap().require_network(Testnet).is_err());
    }

    #[test_case(
        "dash1xyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7tt9qjr"
        => Err(Error::ReservedAddressType(0x31));
        "type after p2mr"
    )]
    #[test_case(
        "dash1cqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7neuzxg"
        => Err(Error::ReservedAddressType(0xc0));
        "type kept for ecdsa outputs"
    )]
    #[test_case(
        "dash1kqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7dq2ayc"
        => Err(Error::NonCoreAddressType(0xb0));
        "platform type"
    )]
    #[test_case(
        "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv7d864u"
        => Err(Error::InvalidBech32mPayloadLength(21));
        "20-byte root"
    )]
    #[test_case(
        "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7ygqn5k"
        => Err(Error::Bech32m(Bech32mError::Checksum(ChecksumError::InvalidResidue)));
        "bech32 checksum"
    )]
    #[test_case(
        "dash1xqqqzqsrqszsvpcgpy9qkrqdpq83qygjzv2p29shrqv35xcur50p735sl35"
        => Err(Error::Bech32m(Bech32mError::Checksum(ChecksumError::InvalidResidue)));
        "one substitution"
    )]
    #[test_case(
        "dash1xqqqzQsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35"
        => matches Err(Error::Bech32m(Bech32mError::Parse(_)));
        "mixed case"
    )]
    #[test_case(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        => matches Err(Error::InvalidBase58PayloadLength(_));
        "another prefix"
    )]
    fn test_p2mr_address_refused(s: &str) -> Result<Address<NetworkUnchecked>, Error> {
        Address::from_str(s)
    }

    /// Spells five-bit groups as a Bech32m string, for payloads no encoder writes.
    fn bech32m_of_groups(groups: impl Iterator<Item = Fe32>) -> String {
        let hrp = Hrp::parse("dash").unwrap();
        groups.with_checksum::<Bech32m>(&hrp).chars().collect()
    }

    #[test]
    fn test_p2mr_address_over_bech32m_length_refused() {
        let hrp = Hrp::parse("dash").unwrap();
        let longest = bech32::encode_lower::<Bech32m>(hrp, &[P2MR_TYPE_BYTE; 49]).unwrap();
        assert_eq!(longest.len(), MAX_BECH32M_LEN);
        assert_eq!(Address::from_str(&longest), Err(Error::InvalidBech32mPayloadLength(49)));

        let too_long = bech32::encode_lower::<Bech32m>(hrp, &[P2MR_TYPE_BYTE; 50]).unwrap();
        assert_eq!(
            Address::from_str(&too_long),
            Err(Error::InvalidBase58PayloadLength(too_long.len() * 11 / 15))
        );
    }

    #[test]
    fn test_p2mr_address_padding_refused() {
        let payload = [&[P2MR_TYPE_BYTE][..], &[0xab; 32]].concat();
        let groups: Vec<Fe32> = payload.iter().copied().bytes_to_fes().collect();
        let addr = Address::p2mr(ScriptMerkleRoot::from_byte_array([0xab; 32]), Mainnet);
        assert_eq!(bech32m_of_groups(groups.iter().copied()), addr.to_string());

        let mut non_zero = groups.clone();
        let last = non_zero.last_mut().unwrap();
        *last = Fe32::try_from(last.to_u8() | 1).unwrap();
        assert_eq!(
            Address::from_str(&bech32m_of_groups(non_zero.into_iter())),
            Err(Error::Bech32m(Bech32mError::Padding(PaddingError::NonZero)))
        );

        let too_much = groups.into_iter().chain([Fe32::Q]);
        assert_eq!(
            Address::from_str(&bech32m_of_groups(too_much)),
            Err(Error::Bech32m(Bech32mError::Padding(PaddingError::TooMuch)))
        );
    }

    #[test]
    fn test_fail_address_from_script() {
        // Test that unrecognized scripts fail
        let unrecognized_script =
            ScriptBuf::from_hex("001161458e330389cd0437ee9fe3641d70cc18").unwrap();
        let expected = Err(Error::UnrecognizedScript);

        assert_eq!(Address::from_script(&unrecognized_script, Network::Mainnet), expected);
    }

    #[test]
    fn valid_address_parses_correctly() {
        let addr = AddressType::from_str("p2pkh").expect("false negative while parsing address");
        assert_eq!(addr, AddressType::P2pkh);

        let addr = AddressType::P2mr.to_string().parse::<AddressType>();
        assert_eq!(addr, Ok(AddressType::P2mr));
    }

    #[test]
    #[cfg(feature = "bincode")]
    fn address_type_bincode_round_trips() {
        let config = bincode::config::standard();
        for (address_type, byte) in
            [(AddressType::P2pkh, 0), (AddressType::P2sh, 1), (AddressType::P2mr, 2)]
        {
            assert_eq!(bincode::encode_to_vec(address_type, config).unwrap(), [byte]);
            let owned: AddressType = bincode::decode_from_slice(&[byte], config).unwrap().0;
            let borrowed: AddressType =
                bincode::borrow_decode_from_slice(&[byte], config).unwrap().0;
            assert_eq!((owned, borrowed), (address_type, address_type));
        }
    }

    #[test]
    fn invalid_address_parses_error() {
        let got = AddressType::from_str("invalid");
        let want = Err(Error::UnknownAddressType("invalid".to_string()));
        assert_eq!(got, want);
    }

    #[test]
    fn test_matches_script_pubkey() {
        let addresses = [
            "XgjvsEewx8SHii5SFYM856eU2qGrJuZ3AN", // P2PKH
            "7fH3aFXJ5TWv5eNScx7m4FCf3XD27mXYHq", // P2SH
            "dash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p735sl35", // P2MR
            "dash1xrllllllllllllllllllllllllllllllllllllllllllllllllll7y4cvuf", // P2MR
        ];
        for addr in &addresses {
            let addr = Address::from_str(addr).unwrap().require_network(Network::Mainnet).unwrap();
            for another in &addresses {
                let another =
                    Address::from_str(another).unwrap().require_network(Network::Mainnet).unwrap();
                assert_eq!(addr.matches_script_pubkey(&another.script_pubkey()), addr == another);
            }
        }
    }

    /// Regression test for the pre-fix behavior in which
    /// `Address<NetworkChecked>::deserialize` hardcoded `Network::Mainnet`.
    ///
    /// A testnet address serialized via serde must round-trip back to a
    /// `NetworkChecked` value that reproduces the original script_pubkey. Before
    /// this fix, deserialization would fail with a "network mismatch" error.
    #[test]
    #[cfg(feature = "serde")]
    fn serde_deserialize_network_checked_testnet_round_trip() {
        // Testnet P2PKH (`y`-prefix) — the pre-fix impl rejected this.
        let original: Address =
            Address::from_str("yWZBnVvSxS5xSq27dHVAJpuqbt7vvwGFL1").unwrap().assume_checked();

        let json = serde_json::to_string(&original).expect("serialize");
        let decoded: Address =
            serde_json::from_str(&json).expect("deserialize NetworkChecked from testnet address");

        assert_eq!(decoded.to_string(), original.to_string());
        assert_eq!(decoded.script_pubkey(), original.script_pubkey());
    }

    /// Serde round-trip must agree with the native bincode `Decode` impl.
    /// Both paths now use `assume_checked()`; this test guards the invariant
    /// so a future "tighten serde with a hardcoded network" regression would
    /// trip here rather than silently diverging.
    #[test]
    #[cfg(all(feature = "serde", feature = "bincode"))]
    fn serde_deserialize_network_checked_agrees_with_bincode_decode() {
        let testnet_strings = [
            "yWZBnVvSxS5xSq27dHVAJpuqbt7vvwGFL1", // P2PKH
            "tdash1xqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7w4yukl", // P2MR
        ];
        for s in testnet_strings {
            let unchecked = Address::<NetworkUnchecked>::from_str(s).unwrap();

            let json = serde_json::to_string(&unchecked.clone().assume_checked()).unwrap();
            let via_serde: Address = serde_json::from_str(&json).unwrap();
            let bytes = bincode::encode_to_vec(
                unchecked.clone().assume_checked(),
                bincode::config::standard(),
            )
            .unwrap();
            let via_bincode: Address =
                bincode::decode_from_slice(&bytes, bincode::config::standard()).unwrap().0;

            let via_assume_checked: Address = unchecked.assume_checked();

            assert_eq!(via_serde.to_string(), via_assume_checked.to_string());
            assert_eq!(via_serde.script_pubkey(), via_assume_checked.script_pubkey());
            assert_eq!(via_bincode.to_string(), via_serde.to_string());
            assert_eq!(via_bincode.to_string(), via_assume_checked.to_string());
            assert_eq!(via_bincode.script_pubkey(), via_serde.script_pubkey());
            assert_eq!(via_bincode.script_pubkey(), via_assume_checked.script_pubkey());
        }
    }

    /// Callers who need network validation opt in via
    /// `Address<NetworkUnchecked>` + `require_network(..)`, as documented on
    /// the deserialize impl. That path must still reject mismatches.
    #[test]
    #[cfg(feature = "serde")]
    fn serde_deserialize_network_unchecked_require_network_still_enforces() {
        let testnet: Address =
            Address::from_str("yWZBnVvSxS5xSq27dHVAJpuqbt7vvwGFL1").unwrap().assume_checked();
        let json = serde_json::to_string(&testnet).expect("serialize");

        let unchecked: Address<NetworkUnchecked> =
            serde_json::from_str(&json).expect("deserialize");
        assert!(
            unchecked.clone().require_network(Network::Mainnet).is_err(),
            "require_network(Mainnet) on a testnet address must still error"
        );
        assert!(
            unchecked.require_network(Network::Testnet).is_ok(),
            "require_network(Testnet) on a testnet address must succeed"
        );
    }
}
