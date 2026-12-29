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

//! BIP32 implementation.
//!
//! Implementation of BIP32 hierarchical deterministic wallets, as defined
//! at <https://github.com/Dash/bips/blob/master/bip-0032.mediawiki>.
//!

use core::default::Default;
use core::fmt;
use core::ops::Index;
use core::str::FromStr;
use std::error;

use dashcore::key::XOnlyPublicKey;
use dashcore_hashes::{hash160, sha512, Hash, HashEngine, Hmac, HmacEngine};
#[cfg(feature = "serde")]
use serde;

#[cfg(feature = "bincode")]
use bincode_derive::{Decode, Encode};
use dashcore::ecdsa::{EcdsaError, EcdsaPublicKey, EcdsaSecretKey, ECDSA_SK_LEN};
use dashcore::{base58, Network};
use hex_conservative::DisplayHex;
use zeroize::Zeroize;

/// XpubIdentifier as a hash160 result
type XpubIdentifier = hash160::Hash;

pub use crate::dip9::{ApplicationKeyPurpose, KeyDerivationType};
pub use dashcore::key::Keypair;

/// A chain code
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub struct ChainCode([u8; 32]);

impl ChainCode {
    /// Create a new ChainCode from a byte array
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        ChainCode(bytes)
    }

    /// Get the inner byte array
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl AsRef<[u8]> for ChainCode {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for ChainCode {
    fn from(bytes: [u8; 32]) -> Self {
        ChainCode(bytes)
    }
}

impl TryFrom<&[u8]> for ChainCode {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        if slice.len() != 32 {
            return Err(Error::InvalidChildNumberFormat);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        Ok(ChainCode(bytes))
    }
}

impl fmt::Display for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0.as_hex())
    }
}

impl fmt::Debug for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ChainCode({})", self)
    }
}

// Manual implementation of Zeroize for ChainCode
// Note: ChainCode is Copy, so this won't prevent copies in registers/stack
impl zeroize::Zeroize for ChainCode {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

// Manual implementation of Zeroize for Fingerprint, so extended-key types in
// other modules (BLS, Ed25519) can wipe their derivation metadata too.
// Note: Fingerprint is Copy, so this won't prevent copies in registers/stack
impl zeroize::Zeroize for Fingerprint {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl fmt::LowerHex for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0.as_hex())
    }
}

impl core::ops::Index<usize> for ChainCode {
    type Output = u8;

    fn index(&self, idx: usize) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::Range<usize>> for ChainCode {
    type Output = [u8];

    fn index(&self, idx: core::ops::Range<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeTo<usize>> for ChainCode {
    type Output = [u8];

    fn index(&self, idx: core::ops::RangeTo<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeFrom<usize>> for ChainCode {
    type Output = [u8];

    fn index(&self, idx: core::ops::RangeFrom<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeFull> for ChainCode {
    type Output = [u8];

    fn index(&self, _: core::ops::RangeFull) -> &Self::Output {
        &self.0[..]
    }
}

impl ChainCode {
    fn from_hmac(hmac: Hmac<sha512::Hash>) -> Self {
        hmac.as_byte_array()[32..].try_into().expect("half of hmac is guaranteed to be 32 bytes")
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ChainCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ChainCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let s = String::deserialize(deserializer)?;
        hex_conservative::decode_to_array(&s).map(ChainCode).map_err(D::Error::custom)
    }
}

/// A fingerprint
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub struct Fingerprint([u8; 4]);

impl Fingerprint {
    /// Create a new Fingerprint from a byte array
    pub fn from_bytes(bytes: [u8; 4]) -> Self {
        Fingerprint(bytes)
    }

    /// Get the inner byte array
    pub fn to_bytes(&self) -> [u8; 4] {
        self.0
    }
}

impl AsRef<[u8]> for Fingerprint {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 4]> for Fingerprint {
    fn from(bytes: [u8; 4]) -> Self {
        Fingerprint(bytes)
    }
}

impl TryFrom<&[u8]> for Fingerprint {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        if slice.len() != 4 {
            return Err(Error::InvalidChildNumberFormat);
        }
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(slice);
        Ok(Fingerprint(bytes))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0.as_hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Fingerprint({})", self)
    }
}

impl core::str::FromStr for Fingerprint {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex_conservative::decode_to_array(s)
            .map(Fingerprint)
            .map_err(|_| Error::InvalidPublicKeyHexLength(s.len()))
    }
}

impl fmt::LowerHex for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0.as_hex())
    }
}

impl core::ops::Index<usize> for Fingerprint {
    type Output = u8;

    fn index(&self, idx: usize) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::Range<usize>> for Fingerprint {
    type Output = [u8];

    fn index(&self, idx: core::ops::Range<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeTo<usize>> for Fingerprint {
    type Output = [u8];

    fn index(&self, idx: core::ops::RangeTo<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeFrom<usize>> for Fingerprint {
    type Output = [u8];

    fn index(&self, idx: core::ops::RangeFrom<usize>) -> &Self::Output {
        &self.0[idx]
    }
}

impl core::ops::Index<core::ops::RangeFull> for Fingerprint {
    type Output = [u8];

    fn index(&self, _: core::ops::RangeFull) -> &Self::Output {
        &self.0[..]
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Fingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&format!("{:x}", self))
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Fingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(|_| D::Error::custom("invalid fingerprint"))
    }
}

/// Extended private key
#[derive(Clone, PartialEq, Eq)]
pub struct ExtendedPrivKey {
    /// The network this key is to be used on
    pub network: Network,
    /// How many derivations this key is from the master (which is 0)
    pub depth: u8,
    /// Fingerprint of the parent key (0 for master)
    pub parent_fingerprint: Fingerprint,
    /// Child number of the key used to derive from parent (0 for master)
    pub child_number: ChildNumber,
    /// Private key
    pub private_key: EcdsaSecretKey,
    /// Chain code
    pub chain_code: ChainCode,
}

// `Drop` (below) calls this, so the value is wiped automatically on scope exit
// with no caller action required. Cf. `RootExtendedPrivKey`.
impl zeroize::Zeroize for ExtendedPrivKey {
    fn zeroize(&mut self) {
        // Secret key material.
        self.private_key.zeroize();
        self.chain_code.zeroize();
        // Derivation metadata — cleared too so the whole value is wiped.
        self.depth.zeroize();
        self.parent_fingerprint.0.zeroize();
        self.child_number = ChildNumber::Normal(ChildIndex::ZERO);
        self.network = Network::Mainnet; // repr(u8)=0 discriminant, the "zero" value
    }
}

impl Drop for ExtendedPrivKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "bincode")]
impl bincode::Encode for ExtendedPrivKey {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        self.network.encode(encoder)?;
        self.depth.encode(encoder)?;
        self.parent_fingerprint.encode(encoder)?;
        self.child_number.encode(encoder)?;
        // Encode the private key as bytes
        self.private_key.to_bytes().encode(encoder)?;
        self.chain_code.encode(encoder)?;
        Ok(())
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for ExtendedPrivKey {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        let network = Network::decode(decoder)?;
        let depth = u8::decode(decoder)?;
        let parent_fingerprint = Fingerprint::decode(decoder)?;
        let child_number = ChildNumber::decode(decoder)?;
        // Decode the private key from bytes
        let private_key_bytes: [u8; 32] = <[u8; 32]>::decode(decoder)?;
        let private_key = EcdsaSecretKey::from_bytes(&private_key_bytes).map_err(|e| {
            bincode::error::DecodeError::OtherString(format!("Invalid private key: {}", e))
        })?;
        let chain_code = ChainCode::decode(decoder)?;

        Ok(ExtendedPrivKey {
            network,
            depth,
            parent_fingerprint,
            child_number,
            private_key,
            chain_code,
        })
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for ExtendedPrivKey {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        <Self as bincode::Decode<C>>::decode(decoder)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ExtendedPrivKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ExtendedPrivKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;
        String::deserialize(deserializer)?.parse().map_err(D::Error::custom)
    }
}

/// Shows the position of the key, never the private key or the chain code.
impl fmt::Debug for ExtendedPrivKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("ExtendedPrivKey")
            .field("network", &self.network)
            .field("depth", &self.depth)
            .field("parent_fingerprint", &self.parent_fingerprint)
            .field("child_number", &self.child_number)
            .finish_non_exhaustive()
    }
}

/// Extended public key
#[derive(Copy, Clone, PartialEq, Eq, Debug, Hash)]
pub struct ExtendedPubKey {
    /// The network this key is to be used on
    pub network: Network,
    /// How many derivations this key is from the master (which is 0)
    pub depth: u8,
    /// Fingerprint of the parent key
    pub parent_fingerprint: Fingerprint,
    /// Child number of the key used to derive from parent (0 for master)
    pub child_number: ChildNumber,
    /// Public key
    pub public_key: EcdsaPublicKey,
    /// Chain code
    pub chain_code: ChainCode,
}

#[cfg(feature = "bincode")]
impl bincode::Encode for ExtendedPubKey {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        self.network.encode(encoder)?;
        self.depth.encode(encoder)?;
        self.parent_fingerprint.encode(encoder)?;
        self.child_number.encode(encoder)?;
        // Encode the public key as bytes (33 bytes for compressed)
        self.public_key.to_compressed().encode(encoder)?;
        self.chain_code.encode(encoder)?;
        Ok(())
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for ExtendedPubKey {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        let network = Network::decode(decoder)?;
        let depth = u8::decode(decoder)?;
        let parent_fingerprint = Fingerprint::decode(decoder)?;
        let child_number = ChildNumber::decode(decoder)?;
        // Decode the public key from bytes (33 bytes for compressed)
        let public_key_bytes: [u8; 33] = <[u8; 33]>::decode(decoder)?;
        let public_key = EcdsaPublicKey::from_bytes(&public_key_bytes).map_err(|e| {
            bincode::error::DecodeError::OtherString(format!("Invalid public key: {}", e))
        })?;
        let chain_code = ChainCode::decode(decoder)?;

        Ok(ExtendedPubKey {
            network,
            depth,
            parent_fingerprint,
            child_number,
            public_key,
            chain_code,
        })
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for ExtendedPubKey {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        <Self as bincode::Decode<C>>::decode(decoder)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ExtendedPubKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ExtendedPubKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;
        String::deserialize(deserializer)?.parse().map_err(D::Error::custom)
    }
}

/// A BIP-32 child index, within [0, 2^31 - 1]
#[derive(Copy, Clone, Default, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "bincode", derive(Encode))]
pub struct ChildIndex(u32);

impl ChildIndex {
    /// The index 0.
    pub const ZERO: Self = ChildIndex(0);

    /// Returns an error if `index` is not within [0, 2^31 - 1].
    pub const fn new(index: u32) -> Result<Self, Error> {
        if index & (1 << 31) == 0 {
            Ok(ChildIndex(index))
        } else {
            Err(Error::InvalidChildNumber(index))
        }
    }

    /// Panics if `index` is not within [0, 2^31 - 1], at compile time in a const context.
    pub const fn new_const(index: u32) -> Self {
        assert!(index & (1 << 31) == 0, "child index must be below 2^31");
        ChildIndex(index)
    }

    /// The index as a number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ChildIndex {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ChildIndex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ChildIndex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        ChildIndex::new(u32::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for ChildIndex {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        ChildIndex::new(u32::decode(decoder)?)
            .map_err(|e| bincode::error::DecodeError::OtherString(e.to_string()))
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for ChildIndex {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        <Self as bincode::Decode<C>>::decode(decoder)
    }
}

/// A child number for a derived key
#[derive(Copy, Clone, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub enum ChildNumber {
    /// Non-hardened key
    Normal(ChildIndex),
    /// Hardened key
    Hardened(ChildIndex),
    /// Non-hardened key, within [0, 2^256 - 1]
    Normal256([u8; 32]),
    /// Hardened key, within [0, 2^256 - 1]
    Hardened256([u8; 32]),
}

impl ChildNumber {
    /// Create a [`Normal`] or [`Hardened`] from an index.
    ///
    /// [`Normal`]: #variant.Normal
    /// [`Hardened`]: #variant.Hardened
    pub fn from_idx(index: ChildIndex, hardened: bool) -> Self {
        if hardened {
            ChildNumber::Hardened(index)
        } else {
            ChildNumber::Normal(index)
        }
    }

    /// Create a non-hardened `ChildNumber` from a 256-bit index.
    pub fn from_normal_idx_256(index: [u8; 32]) -> ChildNumber {
        ChildNumber::Normal256(index)
    }

    /// Create a hardened `ChildNumber` from a 256-bit index.
    pub fn from_hardened_idx_256(index: [u8; 32]) -> ChildNumber {
        ChildNumber::Hardened256(index)
    }

    /// Returns `true` if the child number is a [`Normal`] value.
    ///
    /// [`Normal`]: #variant.Normal
    pub fn is_normal(&self) -> bool {
        !self.is_hardened()
    }

    /// Returns `true` if the child number is a [`Hardened`] value.
    ///
    /// [`Hardened`]: #variant.Hardened
    pub fn is_hardened(&self) -> bool {
        matches!(self, ChildNumber::Hardened(_) | ChildNumber::Hardened256(_))
    }

    /// Returns `true` if the child number is a 256 bit value.
    pub fn is_256_bits(&self) -> bool {
        matches!(self, ChildNumber::Normal256(_) | ChildNumber::Hardened256(_))
    }

    /// Returns the child number that is a single increment from this one.
    pub fn increment(self) -> Result<ChildNumber, Error> {
        match self {
            ChildNumber::Normal(idx) => ChildIndex::new(idx.get() + 1).map(ChildNumber::Normal),
            ChildNumber::Hardened(idx) => ChildIndex::new(idx.get() + 1).map(ChildNumber::Hardened),
            ChildNumber::Normal256(mut index) => {
                // Increment the 256-bit big-endian number represented by index
                let mut carry = 1u8;
                for byte in index.iter_mut().rev() {
                    let (new_byte, overflow) = byte.overflowing_add(carry);
                    *byte = new_byte;
                    carry = if overflow {
                        1
                    } else {
                        0
                    };
                    if carry == 0 {
                        break;
                    }
                }
                if carry != 0 {
                    // Overflow occurred
                    return Err(Error::InvalidChildNumber(0)); // Or define a suitable error
                }
                Ok(ChildNumber::Normal256(index))
            }
            ChildNumber::Hardened256(mut index) => {
                // Increment the 256-bit big-endian number represented by index
                let mut carry = 1u8;
                for byte in index.iter_mut().rev() {
                    let (new_byte, overflow) = byte.overflowing_add(carry);
                    *byte = new_byte;
                    carry = if overflow {
                        1
                    } else {
                        0
                    };
                    if carry == 0 {
                        break;
                    }
                }
                if carry != 0 {
                    // Overflow occurred
                    return Err(Error::InvalidChildNumber(0)); // Or define a suitable error
                }
                Ok(ChildNumber::Hardened256(index))
            }
        }
    }
}

impl From<u32> for ChildNumber {
    fn from(number: u32) -> Self {
        let index = ChildIndex(number & !(1 << 31));
        if number & (1 << 31) != 0 {
            ChildNumber::Hardened(index)
        } else {
            ChildNumber::Normal(index)
        }
    }
}

impl From<ChildNumber> for u32 {
    fn from(cnum: ChildNumber) -> Self {
        match cnum {
            ChildNumber::Normal(index) => index.get(),
            ChildNumber::Hardened(index) => index.get() | (1 << 31),
            ChildNumber::Normal256(_) | ChildNumber::Hardened256(_) => u32::MAX,
        }
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ChildNumber::Hardened(index) => {
                fmt::Display::fmt(&index.get(), f)?;
                let alt = f.alternate();
                f.write_str(if alt {
                    "h"
                } else {
                    "'"
                })
            }
            ChildNumber::Normal(index) => fmt::Display::fmt(&index.get(), f),
            ChildNumber::Hardened256(index) => {
                write!(f, "0x{:x}", index.as_hex())?;
                write!(
                    f,
                    "{}",
                    if f.alternate() {
                        "h"
                    } else {
                        "'"
                    }
                )
            }
            ChildNumber::Normal256(index) => {
                write!(f, "0x{:x}", index.as_hex())
            }
        }
    }
}

impl FromStr for ChildNumber {
    type Err = Error;

    fn from_str(inp: &str) -> Result<ChildNumber, Error> {
        let is_hardened = inp.ends_with('\'') || inp.ends_with('h');
        let index_str = if is_hardened {
            &inp[..inp.len() - 1]
        } else {
            inp
        };

        if index_str.starts_with("0x") || index_str.starts_with("0X") {
            // Parse as a 256-bit hex number
            let hex_str = &index_str[2..];
            let index_bytes = hex_conservative::decode_to_array::<32>(hex_str)
                .map_err(|_| Error::InvalidChildNumberFormat)?;
            if is_hardened {
                Ok(ChildNumber::Hardened256(index_bytes))
            } else {
                Ok(ChildNumber::Normal256(index_bytes))
            }
        } else {
            // Parse as a u32 number
            let index = index_str.parse::<u32>().map_err(|_| Error::InvalidChildNumberFormat)?;
            Ok(ChildNumber::from_idx(ChildIndex::new(index)?, is_hardened))
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ChildNumber {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        u32::deserialize(deserializer).map(ChildNumber::from)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ChildNumber {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        u32::from(*self).serialize(serializer)
    }
}

/// Trait that allows possibly failable conversion from a type into a
/// derivation path
pub trait IntoDerivationPath {
    /// Converts a given type into a [`DerivationPath`] with possible error
    fn into_derivation_path(self) -> Result<DerivationPath, Error>;
}

/// A BIP-32 derivation path.
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Hash)]
pub struct DerivationPath(Vec<ChildNumber>);

#[cfg(feature = "bincode")]
impl bincode::Encode for DerivationPath {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        self.0.encode(encoder)
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for DerivationPath {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        Ok(DerivationPath(Vec::<ChildNumber>::decode(decoder)?))
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for DerivationPath {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        Ok(DerivationPath(Vec::<ChildNumber>::borrow_decode(decoder)?))
    }
}

impl DerivationPath {
    pub fn derive_priv_ecdsa_for_master_seed(
        &self,
        seed: &[u8],
        network: Network,
    ) -> Result<ExtendedPrivKey, Error> {
        let sk = ExtendedPrivKey::new_master(network, seed)?;
        sk.derive_priv(&self)
    }

    pub fn derive_pub_ecdsa_for_master_seed(
        &self,
        seed: &[u8],
        network: Network,
    ) -> Result<ExtendedPubKey, Error> {
        let sk = self.derive_priv_ecdsa_for_master_seed(seed, network)?;
        Ok(ExtendedPubKey::from_priv(&sk))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DerivationPath {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DerivationPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;
        String::deserialize(deserializer)?.parse().map_err(D::Error::custom)
    }
}

impl<I> Index<I> for DerivationPath
where
    Vec<ChildNumber>: Index<I>,
{
    type Output = <Vec<ChildNumber> as Index<I>>::Output;

    #[inline]
    fn index(&self, index: I) -> &Self::Output {
        &self.0[index]
    }
}

impl Default for DerivationPath {
    fn default() -> DerivationPath {
        DerivationPath::master()
    }
}

impl<T> IntoDerivationPath for T
where
    T: Into<DerivationPath>,
{
    fn into_derivation_path(self) -> Result<DerivationPath, Error> {
        Ok(self.into())
    }
}

impl IntoDerivationPath for String {
    fn into_derivation_path(self) -> Result<DerivationPath, Error> {
        self.parse()
    }
}

impl IntoDerivationPath for &str {
    fn into_derivation_path(self) -> Result<DerivationPath, Error> {
        self.parse()
    }
}

impl From<Vec<ChildNumber>> for DerivationPath {
    fn from(numbers: Vec<ChildNumber>) -> Self {
        DerivationPath(numbers)
    }
}

impl From<DerivationPath> for Vec<ChildNumber> {
    fn from(val: DerivationPath) -> Self {
        val.0
    }
}

impl<'a> From<&'a [ChildNumber]> for DerivationPath {
    fn from(numbers: &'a [ChildNumber]) -> Self {
        DerivationPath(numbers.to_vec())
    }
}

impl ::core::iter::FromIterator<ChildNumber> for DerivationPath {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = ChildNumber>,
    {
        DerivationPath(Vec::from_iter(iter))
    }
}

impl<'a> ::core::iter::IntoIterator for &'a DerivationPath {
    type Item = &'a ChildNumber;
    type IntoIter = core::slice::Iter<'a, ChildNumber>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl AsRef<[ChildNumber]> for DerivationPath {
    fn as_ref(&self) -> &[ChildNumber] {
        &self.0
    }
}

impl FromStr for DerivationPath {
    type Err = Error;

    fn from_str(path: &str) -> Result<DerivationPath, Error> {
        let mut parts = path.split('/');
        // First parts must be `m`.
        if parts.next().unwrap() != "m" {
            return Err(Error::InvalidDerivationPathFormat);
        }

        let ret: Result<Vec<ChildNumber>, Error> = parts.map(str::parse).collect();
        Ok(DerivationPath(ret?))
    }
}

/// An iterator over children of a [DerivationPath].
///
/// It is returned by the methods [DerivationPath::children_from],
/// [DerivationPath::normal_children] and [DerivationPath::hardened_children].
pub struct DerivationPathIterator<'a> {
    base: &'a DerivationPath,
    next_child: Option<ChildNumber>,
}

impl<'a> DerivationPathIterator<'a> {
    /// Start a new [DerivationPathIterator] at the given child.
    pub fn start_from(path: &'a DerivationPath, start: ChildNumber) -> DerivationPathIterator<'a> {
        DerivationPathIterator {
            base: path,
            next_child: Some(start),
        }
    }
}

impl<'a> Iterator for DerivationPathIterator<'a> {
    type Item = DerivationPath;

    fn next(&mut self) -> Option<Self::Item> {
        let ret = self.next_child?;
        self.next_child = ret.increment().ok();
        Some(self.base.child(ret))
    }
}

impl DerivationPath {
    /// Returns length of the derivation path
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the derivation path is empty
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Push a child number to the path
    pub fn push(&mut self, child: ChildNumber) {
        self.0.push(child)
    }

    /// Returns derivation path for a master key (i.e. empty derivation path)
    pub fn master() -> DerivationPath {
        DerivationPath(Vec::new())
    }

    /// Returns whether derivation path represents master key (i.e. it's length
    /// is empty). True for `m` path.
    pub fn is_master(&self) -> bool {
        self.0.is_empty()
    }

    /// Create a new [DerivationPath] that is a child of this one.
    pub fn child(&self, cn: ChildNumber) -> DerivationPath {
        let mut path = self.0.clone();
        path.push(cn);
        DerivationPath(path)
    }

    /// Convert into a [DerivationPath] that is a child of this one.
    pub fn into_child(self, cn: ChildNumber) -> DerivationPath {
        let mut path = self.0;
        path.push(cn);
        DerivationPath(path)
    }

    /// Get an [Iterator] over the children of this [DerivationPath]
    /// starting with the given [ChildNumber].
    pub fn children_from(&self, cn: ChildNumber) -> DerivationPathIterator<'_> {
        DerivationPathIterator::start_from(self, cn)
    }

    /// Get an [Iterator] over the unhardened children of this [DerivationPath].
    pub fn normal_children(&self) -> DerivationPathIterator<'_> {
        DerivationPathIterator::start_from(self, ChildNumber::Normal(ChildIndex::ZERO))
    }

    /// Get an [Iterator] over the hardened children of this [DerivationPath].
    pub fn hardened_children(&self) -> DerivationPathIterator<'_> {
        DerivationPathIterator::start_from(self, ChildNumber::Hardened(ChildIndex::ZERO))
    }

    /// Concatenate `self` with `path` and return the resulting new path.
    ///
    /// ```
    /// use key_wallet::{ChildIndex, ChildNumber, DerivationPath};
    /// use std::str::FromStr;
    ///
    /// let base = DerivationPath::from_str("m/42").unwrap();
    ///
    /// let deriv_1 = base.extend(DerivationPath::from_str("m/0/1").unwrap());
    /// let deriv_2 = base.extend(&[
    ///     ChildNumber::Normal(ChildIndex::ZERO),
    ///     ChildNumber::Normal(ChildIndex::new_const(1))
    /// ]);
    ///
    /// assert_eq!(deriv_1, deriv_2);
    /// ```
    #[must_use = "`extend` returns a new path and leaves `self` unchanged"]
    pub fn extend<T: AsRef<[ChildNumber]>>(&self, path: T) -> DerivationPath {
        let mut new_path = self.clone();
        new_path.0.extend_from_slice(path.as_ref());
        new_path
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("m")?;
        for cn in self.0.iter() {
            f.write_str("/")?;
            fmt::Display::fmt(cn, f)?;
        }
        Ok(())
    }
}

impl fmt::Debug for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self, f)
    }
}

/// Full information on the used extended public key: fingerprint of the
/// master extended public key and a derivation path from it.
pub type KeySource = (Fingerprint, DerivationPath);

/// A BIP32 error
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// A pk->pk derivation was attempted on a hardened key
    CannotDeriveFromHardenedKey,
    /// An ECDSA key error occurred
    Ecdsa(EcdsaError),
    /// A child number was provided that was out of range
    InvalidChildNumber(u32),
    /// Invalid childnumber format.
    InvalidChildNumberFormat,
    /// Invalid derivation path format.
    InvalidDerivationPathFormat,
    /// Unknown version magic bytes
    UnknownVersion([u8; 4]),
    /// Encoded extended key data has wrong length
    WrongExtendedKeyLength(usize),
    /// A master key seed must be 16 to 64 bytes
    InvalidSeedLength(usize),
    /// Base58 encoding error
    Base58(base58::DecodeCheckError),
    /// Hexadecimal decoding error
    Hex(hex_conservative::DecodeFixedLengthBytesError),
    /// `PublicKey` hex should be 66 or 130 digits long.
    InvalidPublicKeyHexLength(usize),
    /// Derivation would exceed the maximum depth of 255
    MaxDepthExceeded,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Error::CannotDeriveFromHardenedKey => {
                f.write_str("cannot derive hardened key from public key")
            }
            Error::Ecdsa(ref e) => fmt::Display::fmt(e, f),
            Error::InvalidChildNumber(ref n) => {
                write!(f, "child number {} is invalid (not within [0, 2^31 - 1])", n)
            }
            Error::InvalidChildNumberFormat => f.write_str("invalid child number format"),
            Error::InvalidDerivationPathFormat => f.write_str("invalid derivation path format"),
            Error::UnknownVersion(ref bytes) => {
                write!(f, "unknown version magic bytes: {:?}", bytes)
            }
            Error::WrongExtendedKeyLength(ref len) => {
                write!(f, "encoded extended key data has wrong length {}", len)
            }
            Error::InvalidSeedLength(len) => {
                write!(f, "seed must be 16 to 64 bytes, got {}", len)
            }
            Error::Base58(ref err) => write!(f, "base58 encoding error: {}", err),
            Error::Hex(ref e) => write!(f, "Hexadecimal decoding error: {}", e),
            Error::InvalidPublicKeyHexLength(got) => {
                write!(f, "PublicKey hex should be 66 or 130 digits long, got: {}", got)
            }
            Error::MaxDepthExceeded => f.write_str("derivation depth exceeds 255"),
        }
    }
}

impl error::Error for Error {
    fn cause(&self) -> Option<&dyn error::Error> {
        match *self {
            Error::Ecdsa(ref e) => Some(e),
            _ => None,
        }
    }
}

impl From<EcdsaError> for Error {
    fn from(e: EcdsaError) -> Error {
        Error::Ecdsa(e)
    }
}

impl From<base58::DecodeCheckError> for Error {
    fn from(err: base58::DecodeCheckError) -> Self {
        Error::Base58(err)
    }
}

/// The secret-key half of a BIP32 HMAC-SHA512 output.
fn hmac_secret_half(hmac: &Hmac<sha512::Hash>) -> [u8; ECDSA_SK_LEN] {
    *hmac.as_byte_array().first_chunk::<ECDSA_SK_LEN>().expect("sha512 HMAC output is 64 bytes")
}

impl ExtendedPrivKey {
    /// Construct a new master key from a seed value
    pub fn new_master(network: Network, seed: &[u8]) -> Result<ExtendedPrivKey, Error> {
        // BIP32 seeds are 128 to 512 bits.
        if !(16..=64).contains(&seed.len()) {
            return Err(Error::InvalidSeedLength(seed.len()));
        }

        let mut hmac_engine: HmacEngine<sha512::HashEngine> = HmacEngine::new(b"Bitcoin seed");
        hmac_engine.input(seed);
        let hmac_result: Hmac<sha512::Hash> = hmac_engine.finalize();

        Ok(ExtendedPrivKey {
            network,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::Normal(ChildIndex::ZERO),
            private_key: EcdsaSecretKey::from_bytes(&hmac_secret_half(&hmac_result))?,
            chain_code: ChainCode::from_hmac(hmac_result),
        })
    }

    /// Constructs BIP340 keypair for Schnorr signatures matching the internal secret key
    /// representation.
    pub fn to_keypair(&self) -> Keypair {
        Keypair::from(&self.private_key)
    }

    /// Attempts to derive an extended private key from a path.
    ///
    /// The `path` argument can be both of type `DerivationPath` or `Vec<ChildNumber>`.
    pub fn derive_priv<P: AsRef<[ChildNumber]>>(&self, path: &P) -> Result<ExtendedPrivKey, Error> {
        let mut sk: ExtendedPrivKey = self.clone();
        for cnum in path.as_ref() {
            sk = sk.ckd_priv(*cnum)?;
        }
        Ok(sk)
    }

    /// Private->Private child key derivation
    pub fn ckd_priv(&self, i: ChildNumber) -> Result<ExtendedPrivKey, Error> {
        let mut hmac_engine: HmacEngine<sha512::HashEngine> = HmacEngine::new(&self.chain_code[..]);
        match i {
            ChildNumber::Normal(index) => {
                // Non-hardened key: compute public data and use that
                hmac_engine.input(&self.private_key.public_key().to_compressed()[..]);
                hmac_engine.input(&index.get().to_be_bytes());
            }
            ChildNumber::Hardened(index) => {
                // Hardened key: use only secret data to prevent public derivation
                hmac_engine.input(&[0u8]);
                hmac_engine.input(&self.private_key.to_bytes()[..]);
                hmac_engine.input(&(index.get() | (1 << 31)).to_be_bytes());
            }
            ChildNumber::Normal256(index) => {
                // Non-hardened key with 256-bit index
                hmac_engine.input(&self.private_key.public_key().to_compressed()[..]);
                hmac_engine.input(&index);
            }
            ChildNumber::Hardened256(index) => {
                // Hardened key with 256-bit index
                hmac_engine.input(&[0u8]);
                hmac_engine.input(&self.private_key.to_bytes()[..]);
                hmac_engine.input(&index);
            }
        }
        let hmac_result: Hmac<sha512::Hash> = hmac_engine.finalize();
        // IL added to the parent scalar; `add_tweak` rejects IL >= n and a zero
        // sum, the two cases BIP32 declares invalid.
        let tweaked = self
            .private_key
            .add_tweak(&hmac_secret_half(&hmac_result))
            .expect("statistically impossible to hit");

        Ok(ExtendedPrivKey {
            network: self.network,
            depth: self.depth.checked_add(1).ok_or(Error::MaxDepthExceeded)?,
            parent_fingerprint: self.fingerprint(),
            child_number: i,
            private_key: tweaked,
            chain_code: ChainCode::from_hmac(hmac_result),
        })
    }

    /// Extended private key binary encoding according to BIP 32
    fn encode(&self) -> Vec<u8> {
        if self.child_number.is_256_bits() {
            self.encode_256().to_vec()
        } else {
            self.encode_32().to_vec()
        }
    }

    /// Decoding extended private key from binary data according to BIP 32
    fn decode(data: &[u8]) -> Result<ExtendedPrivKey, Error> {
        match data.len() {
            78 => Self::decode_32(data),
            107 => Self::decode_256(data),
            _ => Err(Error::WrongExtendedKeyLength(data.len())),
        }
    }

    /// Decoding extended private key from binary data according to BIP 32
    fn decode_32(data: &[u8]) -> Result<ExtendedPrivKey, Error> {
        if data.len() != 78 {
            return Err(Error::WrongExtendedKeyLength(data.len()));
        }

        let network = match data {
            [0x04u8, 0x88, 0xAD, 0xE4, ..] => Network::Mainnet,
            [0x04u8, 0x35, 0x83, 0x94, ..] => Network::Testnet,
            [b0, b1, b2, b3, ..] => return Err(Error::UnknownVersion([*b0, *b1, *b2, *b3])),
            _ => unreachable!("length checked above"),
        };

        Ok(ExtendedPrivKey {
            network,
            depth: data[4],
            parent_fingerprint: data[5..9]
                .try_into()
                .expect("9 - 5 == 4, which is the Fingerprint length"),
            child_number: u32::from_be_bytes(data[9..13].try_into().expect("4 byte slice")).into(),
            chain_code: data[13..45]
                .try_into()
                .expect("45 - 13 == 32, which is the ChainCode length"),
            private_key: EcdsaSecretKey::from_bytes(
                data[46..78].try_into().expect("78 - 46 == 32, the key length"),
            )?,
        })
    }

    /// Extended private key binary encoding according to BIP 32
    fn encode_32(&self) -> [u8; 78] {
        let mut ret = [0; 78];
        ret[0..4].copy_from_slice(&self.network.addr_params().ext_secret);
        ret[4] = self.depth;
        ret[5..9].copy_from_slice(&self.parent_fingerprint[..]);
        ret[9..13].copy_from_slice(&u32::from(self.child_number).to_be_bytes());
        ret[13..45].copy_from_slice(&self.chain_code[..]);
        ret[45] = 0;
        ret[46..78].copy_from_slice(&self.private_key.to_bytes()[..]);
        ret
    }

    /// Decoding extended private key from binary data with 256-bit child numbers
    fn decode_256(data: &[u8]) -> Result<ExtendedPrivKey, Error> {
        if data.len() != 107 {
            return Err(Error::WrongExtendedKeyLength(data.len()));
        }

        let version = &data[0..4];
        let network = match version {
            [0x0Eu8, 0xEC, 0xF0, 0x2E] => Network::Mainnet, // Mainnet private
            [0x0Eu8, 0xED, 0x27, 0x74] => Network::Testnet, // Testnet private
            [b0, b1, b2, b3] => return Err(Error::UnknownVersion([*b0, *b1, *b2, *b3])),
            _ => unreachable!("length checked above"),
        };

        let depth = data[4];
        let parent_fingerprint = data[5..9].try_into().expect("4 bytes for fingerprint");

        let hardening_byte = data[9];
        let is_hardened = !matches!(hardening_byte, 0x00);

        let child_number_bytes = data[10..42].try_into().expect("32 bytes for child number");
        let child_number = if is_hardened {
            ChildNumber::Hardened256(child_number_bytes)
        } else {
            ChildNumber::Normal256(child_number_bytes)
        };

        let chain_code = data[42..74].try_into().expect("32 bytes for chain code");
        let private_key = EcdsaSecretKey::from_bytes(
            &<[u8; 32]>::try_from(&data[75..107]).expect("107 - 75 == 32, the key length"),
        )?;

        Ok(ExtendedPrivKey {
            network,
            depth,
            parent_fingerprint,
            child_number,
            private_key,
            chain_code: ChainCode(chain_code),
        })
    }

    /// Encoding extended private key to binary data with 256-bit child numbers
    fn encode_256(&self) -> [u8; 107] {
        let mut ret = [0u8; 107];

        // Version bytes
        let version: [u8; 4] = match self.network {
            Network::Mainnet => [0x0E, 0xEC, 0xF0, 0x2E],
            _ => [0x0E, 0xED, 0x27, 0x74], // Testnet/Devnet/Regtest/Unknown
        };
        ret[0..4].copy_from_slice(&version);

        // Depth
        ret[4] = self.depth;

        // Parent fingerprint
        ret[5..9].copy_from_slice(&self.parent_fingerprint[..]);

        // Hardening byte
        let hardening_byte = match self.child_number {
            ChildNumber::Normal256(_) => 0x00,
            ChildNumber::Hardened256(_) => 0x01,
            _ => panic!("Invalid child number for 256-bit format"),
        };
        ret[9] = hardening_byte;

        // Child number (32 bytes)
        let child_number_bytes = match self.child_number {
            ChildNumber::Normal256(index) | ChildNumber::Hardened256(index) => index,
            _ => panic!("Invalid child number for 256-bit format"),
        };
        ret[10..42].copy_from_slice(&child_number_bytes);

        // Chain code (32 bytes)
        ret[42..74].copy_from_slice(&self.chain_code[..]);

        // Key data (33 bytes)
        ret[74] = 0x00; // Padding for private key
        ret[75..107].copy_from_slice(&self.private_key.to_bytes()[..]);

        ret
    }

    /// Returns the HASH160 of the public key belonging to the xpriv
    pub fn identifier(&self) -> XpubIdentifier {
        ExtendedPubKey::from_priv(self).identifier()
    }

    /// Returns the first four bytes of the identifier
    pub fn fingerprint(&self) -> Fingerprint {
        self.identifier().as_byte_array()[0..4].try_into().expect("4 is the fingerprint length")
    }

    /// Convert to a PrivateKey for signing operations
    pub fn to_priv(&self) -> dashcore::PrivateKey {
        dashcore::PrivateKey::new(self.private_key.clone(), self.network)
    }
}

impl ExtendedPubKey {
    /// Derives a public key from a private key
    #[deprecated(since = "0.28.0", note = "use ExtendedPubKey::from_priv")]
    pub fn from_private(sk: &ExtendedPrivKey) -> ExtendedPubKey {
        ExtendedPubKey::from_priv(sk)
    }

    /// Derives a public key from a private key
    pub fn from_priv(sk: &ExtendedPrivKey) -> ExtendedPubKey {
        ExtendedPubKey {
            network: sk.network,
            depth: sk.depth,
            parent_fingerprint: sk.parent_fingerprint,
            child_number: sk.child_number,
            public_key: sk.private_key.public_key(),
            chain_code: sk.chain_code,
        }
    }

    /// Constructs BIP340 x-only public key for BIP-340 signatures matching the internal public
    /// key representation.
    pub fn to_x_only_pub(&self) -> XOnlyPublicKey {
        XOnlyPublicKey::from(self.public_key)
    }

    /// Attempts to derive an extended public key from a path.
    ///
    /// The `path` argument can be both of type `DerivationPath` or `Vec<ChildNumber>`.
    pub fn derive_pub<P: AsRef<[ChildNumber]>>(&self, path: &P) -> Result<ExtendedPubKey, Error> {
        let mut pk: ExtendedPubKey = *self;
        for cnum in path.as_ref() {
            pk = pk.ckd_pub(*cnum)?
        }
        Ok(pk)
    }

    /// Compute the scalar tweak added to this key to get a child key
    /// Compute the scalar tweak added to this key to get a child key
    pub fn ckd_pub_tweak(&self, i: ChildNumber) -> Result<(EcdsaSecretKey, ChainCode), Error> {
        let (tweak, chain_code) = self.ckd_pub_tweak_bytes(i)?;
        // IL must be less than n (order of the curve)
        Ok((EcdsaSecretKey::from_bytes(&tweak)?, chain_code))
    }

    /// Returns the unchecked tweak and the chain code of a child key. The tweak stays bytes because
    /// an `EcdsaSecretKey` computes its public key, which costs more than the derivation.
    fn ckd_pub_tweak_bytes(
        &self,
        i: ChildNumber,
    ) -> Result<([u8; ECDSA_SK_LEN], ChainCode), Error> {
        match i {
            ChildNumber::Hardened(_) | ChildNumber::Hardened256(_) => {
                Err(Error::CannotDeriveFromHardenedKey)
            }
            ChildNumber::Normal(n) => {
                let mut hmac_engine: HmacEngine<sha512::HashEngine> =
                    HmacEngine::new(&self.chain_code[..]);
                hmac_engine.input(&self.public_key.to_compressed()[..]);
                hmac_engine.input(&n.get().to_be_bytes());

                let hmac_result: Hmac<sha512::Hash> = hmac_engine.finalize();

                let tweak = hmac_secret_half(&hmac_result);
                let chain_code = ChainCode::from_hmac(hmac_result);
                Ok((tweak, chain_code))
            }
            ChildNumber::Normal256(idx) => {
                // UInt256 mode (index >= 2^32)
                let mut hmac_engine: HmacEngine<sha512::HashEngine> =
                    HmacEngine::new(&self.chain_code[..]);

                // HMAC Input: serP(Kpar) || ser256(i)
                hmac_engine.input(&self.public_key.to_compressed()[..]);
                hmac_engine.input(&idx);

                let hmac_result: Hmac<sha512::Hash> = hmac_engine.finalize();

                let tweak = hmac_secret_half(&hmac_result);
                let chain_code = ChainCode::from_hmac(hmac_result);

                Ok((tweak, chain_code))
            }
        }
    }

    /// Public->Public child key derivation
    pub fn ckd_pub(&self, i: ChildNumber) -> Result<ExtendedPubKey, Error> {
        let (tweak, chain_code) = self.ckd_pub_tweak_bytes(i)?;
        let tweaked = self.public_key.add_tweak(&tweak)?;

        Ok(ExtendedPubKey {
            network: self.network,
            depth: self.depth.checked_add(1).ok_or(Error::MaxDepthExceeded)?,
            parent_fingerprint: self.fingerprint(),
            child_number: i,
            public_key: tweaked,
            chain_code,
        })
    }

    /// Extended public key binary encoding according to BIP 32 and DIP-14
    pub fn encode(&self) -> Vec<u8> {
        if self.child_number.is_256_bits() {
            self.encode_256().to_vec()
        } else {
            self.encode_32().to_vec()
        }
    }

    /// Decoding extended public key from binary data according to BIP 32 and DIP-14
    pub fn decode(data: &[u8]) -> Result<ExtendedPubKey, Error> {
        match data.len() {
            78 => Self::decode_32(data),
            107 => Self::decode_256(data),
            _ => Err(Error::WrongExtendedKeyLength(data.len())),
        }
    }

    /// Decoding extended public key from binary data according to BIP 32
    pub fn decode_32(data: &[u8]) -> Result<ExtendedPubKey, Error> {
        if data.len() != 78 {
            return Err(Error::WrongExtendedKeyLength(data.len()));
        }

        let network = match data {
            [0x04u8, 0x88, 0xB2, 0x1E, ..] => Network::Mainnet,
            [0x04u8, 0x35, 0x87, 0xCF, ..] => Network::Testnet,
            [b0, b1, b2, b3, ..] => return Err(Error::UnknownVersion([*b0, *b1, *b2, *b3])),
            _ => unreachable!("length checked above"),
        };

        Ok(ExtendedPubKey {
            network,
            depth: data[4],
            parent_fingerprint: data[5..9]
                .try_into()
                .expect("9 - 5 == 4, which is the Fingerprint length"),
            child_number: u32::from_be_bytes(data[9..13].try_into().expect("4 byte slice")).into(),
            chain_code: data[13..45]
                .try_into()
                .expect("45 - 13 == 32, which is the ChainCode length"),
            public_key: EcdsaPublicKey::from_bytes(&data[45..78])?,
        })
    }

    /// Extended public key binary encoding according to BIP 32
    pub fn encode_32(&self) -> [u8; 78] {
        let mut ret = [0; 78];
        ret[0..4].copy_from_slice(&self.network.addr_params().ext_pubkey);
        ret[4] = self.depth;
        ret[5..9].copy_from_slice(&self.parent_fingerprint[..]);
        ret[9..13].copy_from_slice(&u32::from(self.child_number).to_be_bytes());
        ret[13..45].copy_from_slice(&self.chain_code[..]);
        ret[45..78].copy_from_slice(&self.public_key.to_compressed()[..]);
        ret
    }

    /// Encoding extended public key to binary data with 256-bit child numbers
    fn encode_256(&self) -> [u8; 107] {
        let mut ret = [0u8; 107];

        // Version bytes
        let version: [u8; 4] = match self.network {
            Network::Mainnet => [0x0E, 0xEC, 0xEF, 0xC5],
            _ => [0x0E, 0xED, 0x27, 0x0B], // Testnet/Devnet/Regtest/Unknown
        };
        ret[0..4].copy_from_slice(&version);

        // Depth
        ret[4] = self.depth;

        // Parent fingerprint
        ret[5..9].copy_from_slice(&self.parent_fingerprint[..]);

        // Hardening byte
        let hardening_byte = match self.child_number {
            ChildNumber::Normal256(_) => 0x00,
            ChildNumber::Hardened256(_) => 0x01,
            _ => panic!("Invalid child number for 256-bit format"),
        };
        ret[9] = hardening_byte;

        // Child number (32 bytes)
        let child_number_bytes = match self.child_number {
            ChildNumber::Normal256(index) | ChildNumber::Hardened256(index) => index,
            _ => panic!("Invalid child number for 256-bit format"),
        };
        ret[10..42].copy_from_slice(&child_number_bytes);

        // Chain code (32 bytes)
        ret[42..74].copy_from_slice(&self.chain_code[..]);

        // Key data (33 bytes)
        ret[74..107].copy_from_slice(&self.public_key.to_compressed()[..]);

        ret
    }

    /// Decoding extended public key from binary data with 256-bit child numbers
    fn decode_256(data: &[u8]) -> Result<ExtendedPubKey, Error> {
        if data.len() != 107 {
            return Err(Error::WrongExtendedKeyLength(data.len()));
        }

        let version = &data[0..4];
        let network = match version {
            [0x0Eu8, 0xEC, 0xEF, 0xC5] => Network::Mainnet, // Mainnet public
            [0x0Eu8, 0xED, 0x27, 0x0B] => Network::Testnet, // Testnet public
            [b0, b1, b2, b3] => return Err(Error::UnknownVersion([*b0, *b1, *b2, *b3])),
            _ => unreachable!("length checked above"),
        };

        let depth = data[4];
        let parent_fingerprint = data[5..9].try_into().expect("4 bytes for fingerprint");

        let hardening_byte = data[9];
        let is_hardened = !matches!(hardening_byte, 0x00);

        let child_number_bytes = data[10..42].try_into().expect("32 bytes for child number");
        let child_number = if is_hardened {
            ChildNumber::Hardened256(child_number_bytes)
        } else {
            ChildNumber::Normal256(child_number_bytes)
        };

        let chain_code = data[42..74].try_into().expect("32 bytes for chain code");

        // Key data (33 bytes)
        let public_key = EcdsaPublicKey::from_bytes(&data[74..107])?;

        Ok(ExtendedPubKey {
            network,
            depth,
            parent_fingerprint,
            child_number,
            public_key,
            chain_code: ChainCode(chain_code),
        })
    }

    /// Returns the HASH160 of the compressed public key
    pub fn identifier(&self) -> XpubIdentifier {
        XpubIdentifier::from_byte_array(
            dashcore::PublicKey::new(self.public_key).pubkey_hash().to_byte_array(),
        )
    }

    /// Returns the first four bytes of the identifier
    pub fn fingerprint(&self) -> Fingerprint {
        self.identifier().as_byte_array()[0..4].try_into().expect("4 is the fingerprint length")
    }

    /// Convert to a PublicKey for use in address generation
    pub fn to_pub(&self) -> dashcore::PublicKey {
        dashcore::PublicKey {
            compressed: true,
            inner: self.public_key,
        }
    }
}

impl fmt::Display for ExtendedPrivKey {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.write_str(base58::Base58CkString::encode_unbounded(&self.encode()[..]).as_str())
    }
}

impl FromStr for ExtendedPrivKey {
    type Err = Error;

    fn from_str(inp: &str) -> Result<ExtendedPrivKey, Error> {
        let data = base58::decode_check(inp)?;
        ExtendedPrivKey::decode(&data)
    }
}

impl fmt::Display for ExtendedPubKey {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.write_str(base58::Base58CkString::encode_unbounded(&self.encode()[..]).as_str())
    }
}

impl FromStr for ExtendedPubKey {
    type Err = Error;

    fn from_str(inp: &str) -> Result<ExtendedPubKey, Error> {
        let data = base58::decode_check(inp)?;
        ExtendedPubKey::decode(&data)
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::ChildNumber::{Hardened, Normal};
    use super::*;
    use crate::dip9::{
        DerivationPathReference, DerivationPathType, IndexConstPath,
        IDENTITY_REGISTRATION_PATH_MAINNET,
    };
    use dashcore::Network::{self, Mainnet};
    use hex_conservative::DisplayHex;
    use test_case::{test_case, test_matrix};

    const INDEX_256: &str = "00000000000000000000000000000000000000000000000000000000000000ab";

    #[test]
    fn chain_code_and_fingerprint_debug() {
        assert_eq!(
            format!("{:?}", ChainCode::from([0xab; 32])),
            format!("ChainCode({})", "ab".repeat(32))
        );
        assert_eq!(format!("{:?}", Fingerprint::from([1, 2, 3, 4])), "Fingerprint(01020304)");
    }

    #[test_matrix(["0x", "0X"], [INDEX_256.to_owned(), INDEX_256.to_uppercase()], ["", "'"])]
    fn child_number_256_round_trips(prefix: &str, digits: String, suffix: &str) {
        let parsed: ChildNumber = format!("{prefix}{digits}{suffix}").parse().unwrap();
        assert_eq!(parsed.is_hardened(), !suffix.is_empty());
        assert_eq!(parsed.to_string(), format!("0x{INDEX_256}{suffix}"));
    }

    // 63 digits must not parse as if a trailing `0` were appended.
    #[test_case(&INDEX_256[1..] ; "odd length")]
    #[test_case(&INDEX_256[2..] ; "too short")]
    #[test_case("00000000000000000000000000000000000000000000000000000000000000zz" ; "invalid digit")]
    fn child_number_256_rejects(digits: &str) {
        assert!(format!("0x{digits}").parse::<ChildNumber>().is_err());
    }

    #[test_case::test_case(15 => Err(Error::InvalidSeedLength(15)) ; "too short")]
    #[test_case::test_case(16 => Ok(()) ; "shortest")]
    #[test_case::test_case(64 => Ok(()) ; "longest")]
    #[test_case::test_case(65 => Err(Error::InvalidSeedLength(65)) ; "too long")]
    fn master_seed_length(len: usize) -> Result<(), Error> {
        ExtendedPrivKey::new_master(Mainnet, &vec![0x2a; len]).map(|_| ())
    }

    #[test]
    fn test_parse_derivation_path() {
        assert_eq!(DerivationPath::from_str("42"), Err(Error::InvalidDerivationPathFormat));
        assert_eq!(DerivationPath::from_str("n/0'/0"), Err(Error::InvalidDerivationPathFormat));
        assert_eq!(DerivationPath::from_str("4/m/5"), Err(Error::InvalidDerivationPathFormat));
        assert_eq!(DerivationPath::from_str("m//3/0'"), Err(Error::InvalidChildNumberFormat));
        assert_eq!(DerivationPath::from_str("m/0h/0x"), Err(Error::InvalidChildNumberFormat));
        assert_eq!(
            DerivationPath::from_str("m/2147483648"),
            Err(Error::InvalidChildNumber(2147483648))
        );

        assert_eq!(DerivationPath::master(), DerivationPath::from_str("m").unwrap());
        assert_eq!(DerivationPath::master(), DerivationPath::default());
        assert_eq!(DerivationPath::from_str("m"), Ok(Vec::new().into()));
        assert_eq!(
            DerivationPath::from_str("m/0'"),
            Ok(vec![ChildNumber::Hardened(ChildIndex::ZERO)].into())
        );
        assert_eq!(
            DerivationPath::from_str("m/0'/1"),
            Ok(vec![
                ChildNumber::Hardened(ChildIndex::ZERO),
                ChildNumber::Normal(ChildIndex::new_const(1))
            ]
            .into())
        );
        assert_eq!(
            DerivationPath::from_str("m/0h/1/2'"),
            Ok(vec![
                ChildNumber::Hardened(ChildIndex::ZERO),
                ChildNumber::Normal(ChildIndex::new_const(1)),
                ChildNumber::Hardened(ChildIndex::new_const(2)),
            ]
            .into())
        );
        assert_eq!(
            DerivationPath::from_str("m/0'/1/2h/2"),
            Ok(vec![
                ChildNumber::Hardened(ChildIndex::ZERO),
                ChildNumber::Normal(ChildIndex::new_const(1)),
                ChildNumber::Hardened(ChildIndex::new_const(2)),
                ChildNumber::Normal(ChildIndex::new_const(2)),
            ]
            .into())
        );
        assert_eq!(
            DerivationPath::from_str("m/0'/1/2'/2/1000000000"),
            Ok(vec![
                ChildNumber::Hardened(ChildIndex::ZERO),
                ChildNumber::Normal(ChildIndex::new_const(1)),
                ChildNumber::Hardened(ChildIndex::new_const(2)),
                ChildNumber::Normal(ChildIndex::new_const(2)),
                ChildNumber::Normal(ChildIndex::new_const(1000000000)),
            ]
            .into())
        );
        let s = "m/0'/50/3'/5/545456";
        assert_eq!(DerivationPath::from_str(s), s.into_derivation_path());
        assert_eq!(DerivationPath::from_str(s), s.to_string().into_derivation_path());
    }

    #[test]
    fn test_derivation_path_conversion_index() {
        let path = DerivationPath::from_str("m/0h/1/2'").unwrap();
        let numbers: Vec<ChildNumber> = path.clone().into();
        let path2: DerivationPath = numbers.into();
        assert_eq!(path, path2);
        assert_eq!(
            &path[..2],
            &[
                ChildNumber::Hardened(ChildIndex::ZERO),
                ChildNumber::Normal(ChildIndex::new_const(1))
            ]
        );
        let indexed: DerivationPath = path[..2].into();
        assert_eq!(indexed, DerivationPath::from_str("m/0h/1").unwrap());
        assert_eq!(indexed.child(ChildNumber::Hardened(ChildIndex::new_const(2))), path);
    }

    fn test_path(
        network: Network,
        seed: &[u8],
        path: DerivationPath,
        expected_sk: &str,
        expected_pk: &str,
    ) {
        let mut sk = ExtendedPrivKey::new_master(network, seed).unwrap();
        let mut pk = ExtendedPubKey::from_priv(&sk);

        // Check derivation convenience method for ExtendedPrivKey
        assert_eq!(&sk.derive_priv(&path).unwrap().to_string()[..], expected_sk);

        // Check derivation convenience method for ExtendedPubKey, should error
        // appropriately if any ChildNumber is hardened
        if path.0.iter().any(|cnum| cnum.is_hardened()) {
            assert_eq!(pk.derive_pub(&path), Err(Error::CannotDeriveFromHardenedKey));
        } else {
            assert_eq!(&pk.derive_pub(&path).unwrap().to_string()[..], expected_pk);
        }

        // Derive keys, checking hardened and non-hardened derivation one-by-one
        for &num in path.0.iter() {
            sk = sk.ckd_priv(num).unwrap();
            match num {
                Normal(_) | ChildNumber::Normal256(_) => {
                    let pk2 = pk.ckd_pub(num).unwrap();
                    pk = ExtendedPubKey::from_priv(&sk);
                    assert_eq!(pk, pk2);
                }
                Hardened(_) | ChildNumber::Hardened256(_) => {
                    assert_eq!(pk.ckd_pub(num), Err(Error::CannotDeriveFromHardenedKey));
                    pk = ExtendedPubKey::from_priv(&sk);
                }
            }
        }

        // Check result against expected base58
        assert_eq!(&sk.to_string()[..], expected_sk);
        assert_eq!(&pk.to_string()[..], expected_pk);
        // Check decoded base58 against result
        let decoded_sk = ExtendedPrivKey::from_str(expected_sk);
        let decoded_pk = ExtendedPubKey::from_str(expected_pk);
        assert_eq!(Ok(sk), decoded_sk);
        assert_eq!(Ok(pk), decoded_pk);
    }

    #[test]
    fn test_increment() {
        let idx = 9345497; // randomly generated, I promise
        let cn = ChildNumber::Normal(ChildIndex::new(idx).unwrap());
        assert_eq!(
            cn.increment().ok(),
            Some(ChildNumber::Normal(ChildIndex::new(idx + 1).unwrap()))
        );
        let cn = ChildNumber::Hardened(ChildIndex::new(idx).unwrap());
        assert_eq!(
            cn.increment().ok(),
            Some(ChildNumber::Hardened(ChildIndex::new(idx + 1).unwrap()))
        );

        let max = (1 << 31) - 1;
        let cn = ChildNumber::Normal(ChildIndex::new(max).unwrap());
        assert_eq!(cn.increment().err(), Some(Error::InvalidChildNumber(1 << 31)));
        let cn = ChildNumber::Hardened(ChildIndex::new(max).unwrap());
        assert_eq!(cn.increment().err(), Some(Error::InvalidChildNumber(1 << 31)));

        let cn = ChildNumber::Normal(ChildIndex::new_const(350));
        let path = DerivationPath::from_str("m/42'").unwrap();
        let mut iter = path.children_from(cn);
        assert_eq!(iter.next(), Some("m/42'/350".parse().unwrap()));
        assert_eq!(iter.next(), Some("m/42'/351".parse().unwrap()));

        let path = DerivationPath::from_str("m/42'/350'").unwrap();
        let mut iter = path.normal_children();
        assert_eq!(iter.next(), Some("m/42'/350'/0".parse().unwrap()));
        assert_eq!(iter.next(), Some("m/42'/350'/1".parse().unwrap()));

        let path = DerivationPath::from_str("m/42'/350'").unwrap();
        let mut iter = path.hardened_children();
        assert_eq!(iter.next(), Some("m/42'/350'/0'".parse().unwrap()));
        assert_eq!(iter.next(), Some("m/42'/350'/1'".parse().unwrap()));

        let cn = ChildNumber::Hardened(ChildIndex::new_const(42350));
        let path = DerivationPath::from_str("m/42'").unwrap();
        let mut iter = path.children_from(cn);
        assert_eq!(iter.next(), Some("m/42'/42350'".parse().unwrap()));
        assert_eq!(iter.next(), Some("m/42'/42351'".parse().unwrap()));

        let cn = ChildNumber::Hardened(ChildIndex::new(max).unwrap());
        let path = DerivationPath::from_str("m/42'").unwrap();
        let mut iter = path.children_from(cn);
        assert!(iter.next().is_some());
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_vector_1() {
        let seed = hex_conservative::decode_to_vec("000102030405060708090a0b0c0d0e0f").unwrap();

        // m
        test_path(
            Mainnet,
            &seed,
            "m".parse().unwrap(),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        );

        // m/0h
        test_path(
            Mainnet,
            &seed,
            "m/0h".parse().unwrap(),
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
        );

        // m/0h/1
        test_path(
            Mainnet,
            &seed,
            "m/0h/1".parse().unwrap(),
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
        );

        // m/0h/1/2h
        test_path(
            Mainnet,
            &seed,
            "m/0h/1/2h".parse().unwrap(),
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
        );

        // m/0h/1/2h/2
        test_path(
            Mainnet,
            &seed,
            "m/0h/1/2h/2".parse().unwrap(),
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
        );

        // m/0h/1/2h/2/1000000000
        test_path(
            Mainnet,
            &seed,
            "m/0h/1/2h/2/1000000000".parse().unwrap(),
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
        );
    }

    #[test]
    fn test_vector_2() {
        let seed = hex_conservative::decode_to_vec("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();

        // m
        test_path(
            Mainnet,
            &seed,
            "m".parse().unwrap(),
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
        );

        // m/0
        test_path(
            Mainnet,
            &seed,
            "m/0".parse().unwrap(),
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
        );

        // m/0/2147483647h
        test_path(
            Mainnet,
            &seed,
            "m/0/2147483647h".parse().unwrap(),
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
        );

        // m/0/2147483647h/1
        test_path(
            Mainnet,
            &seed,
            "m/0/2147483647h/1".parse().unwrap(),
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
        );

        // m/0/2147483647h/1/2147483646h
        test_path(
            Mainnet,
            &seed,
            "m/0/2147483647h/1/2147483646h".parse().unwrap(),
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        );

        // m/0/2147483647h/1/2147483646h/2
        test_path(
            Mainnet,
            &seed,
            "m/0/2147483647h/1/2147483646h/2".parse().unwrap(),
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
        );
    }

    #[test]
    fn test_vector_3() {
        let seed = hex_conservative::decode_to_vec("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be").unwrap();

        // m
        test_path(
            Mainnet,
            &seed,
            "m".parse().unwrap(),
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
            "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
        );

        // m/0h
        test_path(
            Mainnet,
            &seed,
            "m/0h".parse().unwrap(),
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    pub fn encode_decode_childnumber() {
        serde_round_trip!(ChildNumber::Normal(ChildIndex::ZERO));
        serde_round_trip!(ChildNumber::Normal(ChildIndex::new_const(1)));
        serde_round_trip!(ChildNumber::Normal(ChildIndex::new_const((1 << 31) - 1)));
        serde_round_trip!(ChildNumber::Hardened(ChildIndex::ZERO));
        serde_round_trip!(ChildNumber::Hardened(ChildIndex::new_const(1)));
        serde_round_trip!(ChildNumber::Hardened(ChildIndex::new_const((1 << 31) - 1)));
    }

    #[test]
    #[cfg(feature = "serde")]
    pub fn encode_fingerprint_chaincode() {
        use serde_json;
        let fp = Fingerprint::from([1u8, 2, 3, 42]);
        let cc = ChainCode::from([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8,
            9, 0, 1, 2,
        ]);

        serde_round_trip!(fp);
        serde_round_trip!(cc);

        assert_eq!("\"0102032a\"", serde_json::to_string(&fp).unwrap());
        assert_eq!(
            "\"0102030405060708090001020304050607080900010203040506070809000102\"",
            serde_json::to_string(&cc).unwrap()
        );
        assert_eq!("0102032a", fp.to_string());
        assert_eq!(
            "0102030405060708090001020304050607080900010203040506070809000102",
            cc.to_string()
        );
    }

    #[test]
    fn fmt_child_number() {
        assert_eq!("000005h", &format!("{:#06}", ChildNumber::Hardened(ChildIndex::new_const(5))));
        assert_eq!("5h", &format!("{:#}", ChildNumber::Hardened(ChildIndex::new_const(5))));
        assert_eq!("000005'", &format!("{:06}", ChildNumber::Hardened(ChildIndex::new_const(5))));
        assert_eq!("5'", &format!("{}", ChildNumber::Hardened(ChildIndex::new_const(5))));
        assert_eq!("42", &format!("{}", ChildNumber::Normal(ChildIndex::new_const(42))));
        assert_eq!("000042", &format!("{:06}", ChildNumber::Normal(ChildIndex::new_const(42))));
    }

    #[test]
    #[should_panic(expected = "Ecdsa(InvalidSecretKey)")]
    fn schnorr_broken_privkey_zeros() {
        /* this is how we generate key:
        let mut sk = ONE_KEY;

        let zeros = [0u8; 32];
        unsafe {
            sk.as_mut_ptr().copy_from(zeros.as_ptr(), 32);
        }

        let xpriv = ExtendedPrivKey {
            network: Network::Mainnet,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::Normal(ChildIndex::ZERO),
            private_key: sk,
            chain_code: ChainCode::from(&[0u8; 32][..])
        };

        println!("{}", xpriv);
         */

        // Xpriv having secret key set to all zeros
        let xpriv_str = "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx";
        ExtendedPrivKey::from_str(xpriv_str).unwrap();
    }

    #[test]
    #[should_panic(expected = "Ecdsa(InvalidSecretKey)")]
    fn schnorr_broken_privkey_ffs() {
        // Xpriv having secret key set to all 0xFF's
        let xpriv_str = "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fENZ3QzxW";
        ExtendedPrivKey::from_str(xpriv_str).unwrap();
    }

    #[test]
    fn test_dashpay_vector_1() {
        let seed = hex_conservative::decode_to_vec("b16d3782e714da7c55a397d5f19104cfed7ffa8036ac514509bbb50807f8ac598eeb26f0797bd8cc221a6cbff2168d90a5e9ee025a5bd977977b9eccd97894bb").unwrap();

        // Test Vector 1: Non-hardened / Hardened path example
        test_path(
            Network::Testnet,
            &seed,
            "m/0x775d3854c910b7dee436869c4724bed2fe0784e198b8a39f02bbb49d8ebcfc3b/\
         0xf537439f36d04a15474ff7423e4b904a14373fafb37a41db74c84f1dbb5c89a6'/\
         0x4c4592ca670c983fc43397dfd21a6f427fac9b4ac53cb4dcdc6522ec51e81e79/0"
                .parse()
                .unwrap(),
            "tprv8iNr6Z8PgAHmYSgMKGbq42kMVAAQmwmzm5iTJdUXoxLf25zG3GeRCvnEdC6HKTHkU59nZkfjvcGk9VW2YHsFQMwsZrQLyNrGx9c37kgb368",
            "tpubDF4tEyAdpXySRui9CvGRTSQU4BgLwGxuLPKEb9WqEE93raF2ffU1PRQ6oJHCgZ7dArzcMj9iKG8s8EFA1DdwgzWAXs61uFuRE1bQi8kAmLy",
        );
    }

    #[test]
    fn test_dashpay_vector_2() {
        let seed = hex_conservative::decode_to_vec("b16d3782e714da7c55a397d5f19104cfed7ffa8036ac514509bbb50807f8ac598eeb26f0797bd8cc221a6cbff2168d90a5e9ee025a5bd977977b9eccd97894bb").unwrap();

        // Test Vector 2: Multiple hardened derivations with final non-hardened index
        test_path(
            Network::Testnet,
            &seed,
            "m/9'/5'/15'/0'/\
         0x555d3854c910b7dee436869c4724bed2fe0784e198b8a39f02bbb49d8ebcfc3a'/\
         0xa137439f36d04a15474ff7423e4b904a14373fafb37a41db74c84f1dbb5c89b5'/0"
                .parse()
                .unwrap(),
            "tprv8p9LqE2tA2b94gc3ciRNA525WVkFvzkcC9qjpKEcGaTqjb9u2pwTXj41KkZTj3c1a6fJUpyXRfcB4dimsYsLMjQjsTJwi5Ukx6tJ5BpmYpx",
            "tpubDLqNye58JQGox9dqWN5xZUgC5XGC6KwWmTSX6qGugrGEa5QffDm3iDfsVtX7qyXuWoQsXA6YCSuckKshyjnwiGGoYWHonAv2X98HTU613UH",
        );
    }

    #[test]
    fn test_dashpay_vector_3() {
        let seed = hex_conservative::decode_to_vec("b16d3782e714da7c55a397d5f19104cfed7ffa8036ac514509bbb50807f8ac598eeb26f0797bd8cc221a6cbff2168d90a5e9ee025a5bd977977b9eccd97894bb").unwrap();

        // Test Vector 3: Non-hardened derivation
        test_path(
            Network::Testnet,
            &seed,
            "m/0x775d3854c910b7dee436869c4724bed2fe0784e198b8a39f02bbb49d8ebcfc3b".parse().unwrap(),
            "dpts1vgMVEs9mmv1YLwURCeoTn9CFMZ8JMVhyZuxQSKttNSETR3zydMFHMKTTNDQPf6nnupCCtcNnSu3nKZXAJhaguyoJWD4Ju5PE6PSkBqAKWci7HLz37qmFmZZU6GMkLvNLtST2iV8NmqqbX37c45",
            "dptp1C5gGd8NzvAke5WNKyRfpDRyvV2UZ3jjrZVZU77qk9yZemMGSdZpkWp7y6wt3FzvFxAHSW8VMCaC1p6Ny5EqWuRm2sjvZLUUFMMwXhmW6eS69qjX958RYBH5R8bUCGZkCfUyQ8UVWcx9katkrRr",
        );
    }

    #[test]
    fn test_dashpay_vector_4() {
        let seed = hex_conservative::decode_to_vec("b16d3782e714da7c55a397d5f19104cfed7ffa8036ac514509bbb50807f8ac598eeb26f0797bd8cc221a6cbff2168d90a5e9ee025a5bd977977b9eccd97894bb").unwrap();

        // Test Vector 4: Hardened path with complex indices
        test_path(
            Network::Testnet,
            &seed,
            "m/0x775d3854c910b7dee436869c4724bed2fe0784e198b8a39f02bbb49d8ebcfc3b/\
         0xf537439f36d04a15474ff7423e4b904a14373fafb37a41db74c84f1dbb5c89a6'"
                .parse()
                .unwrap(),
            "dpts1vwRsaPMQfqwp59ELpx5UeuYtdaMCJyGTwiGtr8zgf6qWPMWnhPpg8R73hwR1xLibbdKVdh17zfwMxFEMxZzBKUgPwvuosUGDKW4ayZjs3AQB9EGRcVpDoFT8V6nkcc6KzksmZxvmDcd3MqiPEu",
            "dptp1CLkexeadp6guoi8Fbiwq6CLZm3hT1DJLwHsxWvwYSeAhjenFhcQ9HumZSftfZEr4dyQjFD7gkM5bSn6Aj7F1Jve8KTn4JsMEaj9dFyJkYs4Ga5HSUqeajxGVmzaY1pEioDmvUtZL3J1NCDCmzQ",
        );
    }

    const HEX_SEED: &str = "368a0691faa33e646108368dc0d9a1f9c440e0c5393ffd2def5ed2200d6019d0f7094c24503d6d1209756ac5bfd87731b0e816736de8f5f44ea636d2b830b3bf";

    #[test]
    fn test_bip_44_account_path() {
        let path = DerivationPath::bip_44_account(Network::Mainnet, ChildIndex::ZERO);
        assert_eq!(path.to_string(), "m/44'/5'/0'");
    }

    #[test]
    fn test_bip_44_payment_path() {
        let path = DerivationPath::bip_44_payment_path(
            Network::Mainnet,
            ChildIndex::ZERO,
            true,
            ChildIndex::ZERO,
        );
        assert_eq!(path.to_string(), "m/44'/5'/0'/1/0");

        let path = DerivationPath::bip_44_payment_path(
            Network::Testnet,
            ChildIndex::new_const(1),
            false,
            ChildIndex::new_const(42),
        );
        assert_eq!(path.to_string(), "m/44'/1'/1'/0/42");
    }

    #[test]
    fn child_index_deserialization_rejects_values_past_31_bits() {
        let cfg = bincode::config::standard();
        let decode = |n: u32| {
            let bytes = bincode::encode_to_vec(n, cfg).unwrap();
            bincode::decode_from_slice::<ChildIndex, _>(&bytes, cfg).map(|(i, _)| i.get())
        };
        assert_eq!(decode(0x7fff_ffff).unwrap(), 0x7fff_ffff);
        assert!(decode(0x8000_0000).is_err());

        assert_eq!(serde_json::from_str::<ChildIndex>("2147483647").unwrap().get(), 0x7fff_ffff);
        assert!(serde_json::from_str::<ChildIndex>("2147483648").is_err());
    }

    #[test]
    fn test_coinjoin_path() {
        let path = DerivationPath::coinjoin_path(Network::Mainnet, ChildIndex::ZERO);
        assert_eq!(path.to_string(), "m/9'/5'/4'/0'");

        let path = DerivationPath::coinjoin_path(Network::Testnet, ChildIndex::new_const(1));
        assert_eq!(path.to_string(), "m/9'/1'/4'/1'");
    }

    #[test]
    fn test_identity_registration_path() {
        let path =
            DerivationPath::identity_registration_path(Network::Mainnet, ChildIndex::new_const(10));
        assert_eq!(path.to_string(), "m/9'/5'/5'/1'/10'");
    }

    #[test]
    fn test_identity_top_up_path() {
        let path = DerivationPath::identity_top_up_path(
            Network::Testnet,
            ChildIndex::new_const(2),
            ChildIndex::new_const(3),
        );
        assert_eq!(path.to_string(), "m/9'/1'/5'/2'/2'/3");
    }

    #[test]
    fn test_identity_invitation_path() {
        let path =
            DerivationPath::identity_invitation_path(Network::Mainnet, ChildIndex::new_const(15));
        assert_eq!(path.to_string(), "m/9'/5'/5'/3'/15'");
    }

    #[test]
    fn test_asset_lock_address_top_up_path() {
        let path = DerivationPath::asset_lock_address_top_up_path(
            Network::Mainnet,
            ChildIndex::new_const(7),
        );
        assert_eq!(path.to_string(), "m/9'/5'/5'/4'/7'");

        let path =
            DerivationPath::asset_lock_address_top_up_path(Network::Testnet, ChildIndex::ZERO);
        assert_eq!(path.to_string(), "m/9'/1'/5'/4'/0'");
    }

    #[test]
    fn test_asset_lock_shielded_address_top_up_path() {
        let path = DerivationPath::asset_lock_shielded_address_top_up_path(
            Network::Mainnet,
            ChildIndex::new_const(3),
        );
        assert_eq!(path.to_string(), "m/9'/5'/5'/5'/3'");

        let path = DerivationPath::asset_lock_shielded_address_top_up_path(
            Network::Testnet,
            ChildIndex::new_const(1),
        );
        assert_eq!(path.to_string(), "m/9'/1'/5'/5'/1'");
    }

    #[test]
    fn test_identity_authentication_path() {
        let path = DerivationPath::identity_authentication_path(
            Network::Mainnet,
            KeyDerivationType::ECDSA,
            ChildIndex::new_const(1),
            ChildIndex::new_const(2),
        );
        assert_eq!(path.to_string(), "m/9'/5'/5'/0'/0'/1'/2'");

        let path = DerivationPath::identity_authentication_path(
            Network::Testnet,
            KeyDerivationType::BLS,
            ChildIndex::new_const(2),
            ChildIndex::new_const(3),
        );
        assert_eq!(path.to_string(), "m/9'/1'/5'/0'/1'/2'/3'");
    }

    #[test]
    fn test_application_session_authentication_path() {
        let path = DerivationPath::application_session_authentication_path(
            Network::Mainnet,
            [0x01; 32],
            [0x02; 32],
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/5'/5'/6'/0'/0x{}'/0x{}'", "01".repeat(32), "02".repeat(32))
        );

        let path = DerivationPath::application_session_authentication_path(
            Network::Testnet,
            [0x01; 32],
            [0x02; 32],
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/1'/5'/6'/0'/0x{}'/0x{}'", "01".repeat(32), "02".repeat(32))
        );
    }

    #[test]
    fn test_application_encryption_path() {
        let path = DerivationPath::application_encryption_path(
            Network::Mainnet,
            [0x01; 32],
            [0x02; 32],
            ApplicationKeyPurpose::Encryption,
            ChildIndex::ZERO,
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/5'/5'/7'/0'/0x{}'/0x{}'/1'/0'", "01".repeat(32), "02".repeat(32))
        );

        let path = DerivationPath::application_encryption_path(
            Network::Testnet,
            [0x01; 32],
            [0x02; 32],
            ApplicationKeyPurpose::Decryption,
            ChildIndex::new_const(7),
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/1'/5'/7'/0'/0x{}'/0x{}'/2'/7'", "01".repeat(32), "02".repeat(32))
        );

        let max = (1u32 << 31) - 1;
        let path = DerivationPath::application_encryption_path(
            Network::Mainnet,
            [0x01; 32],
            [0x02; 32],
            ApplicationKeyPurpose::Encryption,
            ChildIndex::new_const(max),
        );
        assert_eq!(path[path.len() - 1], ChildNumber::Hardened(ChildIndex::new_const(max)));
    }

    #[test]
    fn test_application_encryption_path_without_rotation() {
        let path = DerivationPath::application_encryption_path_without_rotation(
            Network::Mainnet,
            [0x01; 32],
            [0x02; 32],
            ApplicationKeyPurpose::Encryption,
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/5'/5'/7'/0'/0x{}'/0x{}'/1'", "01".repeat(32), "02".repeat(32))
        );

        let path = DerivationPath::application_encryption_path_without_rotation(
            Network::Testnet,
            [0x01; 32],
            [0x02; 32],
            ApplicationKeyPurpose::Decryption,
        );
        assert_eq!(
            path.to_string(),
            format!("m/9'/1'/5'/7'/0'/0x{}'/0x{}'/2'", "01".repeat(32), "02".repeat(32))
        );
    }

    #[test]
    fn test_key_exchange_sender_recovery_path() {
        let path =
            DerivationPath::key_exchange_sender_recovery_path(Network::Mainnet, ChildIndex::ZERO);
        assert_eq!(path.to_string(), "m/9'/5'/5'/8'/0'");

        let path = DerivationPath::key_exchange_sender_recovery_path(
            Network::Testnet,
            ChildIndex::new_const(3),
        );
        assert_eq!(path.to_string(), "m/9'/1'/5'/8'/3'");
    }

    /// Pinned public keys for the all-zero-entropy test mnemonic. A change here orphans registered
    /// encryption keys, which wallets re-derive from seed. The uniform ids match the vectors
    /// dashpay/platform pins; the non-uniform ones catch a byte-order or argument-order change.
    #[test]
    fn test_application_key_vectors() {
        let seed = crate::mnemonic::Mnemonic::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
        .to_seed("");
        let ascending: [u8; 32] = core::array::from_fn(|i| i as u8);
        let descending: [u8; 32] = core::array::from_fn(|i| 0xff - i as u8);
        let public_key_hex = |path: DerivationPath, network| {
            path.derive_pub_ecdsa_for_master_seed(&seed[..], network)
                .unwrap()
                .public_key
                .to_compressed()
                .to_lower_hex_string()
        };

        let session = |identity_id, request_id| {
            public_key_hex(
                DerivationPath::application_session_authentication_path(
                    Network::Testnet,
                    identity_id,
                    request_id,
                ),
                Network::Testnet,
            )
        };
        let encryption = |identity_id, contract_id, key_purpose, rotation| {
            public_key_hex(
                DerivationPath::application_encryption_path(
                    Network::Mainnet,
                    identity_id,
                    contract_id,
                    key_purpose,
                    rotation,
                ),
                Network::Mainnet,
            )
        };
        let legacy_encryption = |identity_id, contract_id, key_purpose| {
            public_key_hex(
                DerivationPath::application_encryption_path_without_rotation(
                    Network::Mainnet,
                    identity_id,
                    contract_id,
                    key_purpose,
                ),
                Network::Mainnet,
            )
        };

        assert_eq!(
            session([0x35; 32], [0x6B; 32]),
            "022c8b2e806244482374b1caf8306146dc03aad3b99a5954efd5e70a0eddd37a5d"
        );
        assert_eq!(
            session(ascending, descending),
            "0278ad78c1a220924bf0e06e1111c61422efeace068f30efa825604b436970b230"
        );

        // Keys under the DIP-13 layout, which ends with the hardened rotation level.
        assert_eq!(
            encryption([0x35; 32], [0x6B; 32], ApplicationKeyPurpose::Encryption, ChildIndex::ZERO),
            "031a882c119e2b1f8e0349b444d877afa2599efeef49a26930fd25518cb6e9d57a"
        );
        assert_eq!(
            encryption(
                [0x35; 32],
                [0x6B; 32],
                ApplicationKeyPurpose::Encryption,
                ChildIndex::new_const(1)
            ),
            "03d0f6f0f48d968b9554d8e7fe467d7135bacf29d5c4994ca593bd10ebeed696f6"
        );
        assert_eq!(
            encryption(ascending, descending, ApplicationKeyPurpose::Encryption, ChildIndex::ZERO),
            "02dfed57ddaaea8c0758e8da44513520038eb8d6b0b92109953c14d6ab1087259b"
        );
        assert_eq!(
            encryption(ascending, descending, ApplicationKeyPurpose::Decryption, ChildIndex::ZERO),
            "020bcde800f41ad1f924477a9502f111445224cc9ab70114ae4e5099ba02bdd034"
        );
        assert_eq!(
            encryption(
                ascending,
                descending,
                ApplicationKeyPurpose::Decryption,
                ChildIndex::new_const(1)
            ),
            "021b97869c21933673076a938337c28848c8bf8094bbe6883e3a4acbf33c639072"
        );

        // Pre-DIP keys that wallets derive only to recognise earlier registrations.
        assert_eq!(
            legacy_encryption([0x35; 32], [0x6B; 32], ApplicationKeyPurpose::Encryption),
            "03e989de1b62f137231cc06659c810c17100becd1f5e23d5710faa7602769fe434"
        );
        assert_eq!(
            legacy_encryption(ascending, descending, ApplicationKeyPurpose::Encryption),
            "03c4e462229f176595ec17e28e9096d3cfbc42496fb8ed4d48f8f58355d6105aa9"
        );
        assert_eq!(
            legacy_encryption(ascending, descending, ApplicationKeyPurpose::Decryption),
            "031fd0a3cfc01bebb89d43c2e12a6321c37ebdacb62c09495899e5b65a24fa5c99"
        );

        // The builder's path is the documented string, byte order included.
        let parsed: DerivationPath = format!(
            "m/9'/1'/5'/6'/0'/0x{}'/0x{}'",
            ascending.to_lower_hex_string(),
            descending.to_lower_hex_string()
        )
        .parse()
        .unwrap();
        assert_eq!(
            parsed,
            DerivationPath::application_session_authentication_path(
                Network::Testnet,
                ascending,
                descending,
            )
        );
        let parsed: DerivationPath = format!(
            "m/9'/5'/5'/7'/0'/0x{}'/0x{}'/2'/1'",
            ascending.to_lower_hex_string(),
            descending.to_lower_hex_string()
        )
        .parse()
        .unwrap();
        assert_eq!(
            parsed,
            DerivationPath::application_encryption_path(
                Network::Mainnet,
                ascending,
                descending,
                ApplicationKeyPurpose::Decryption,
                ChildIndex::new_const(1),
            )
        );
    }

    #[test]
    fn test_derive_priv_ecdsa_for_master_seed() {
        let path = DerivationPath::bip_44_account(Network::Mainnet, ChildIndex::ZERO);
        let sk = path
            .derive_priv_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(
            sk.to_string(),
            "xprv9yiAr178GdLQhB7qVbi6YQ76jopjKcUB6gGFZzYjdCNSmq1fU1RG13K3f3UP1EPNPSerY4conJPozCYeKz9QGmmvZ3CFML3qet8YVCwiTrN"
        );
        // Add correct expected value
    }

    #[test]
    fn test_derive_pub_ecdsa_for_master_seed() {
        let path = DerivationPath::bip_44_account(Network::Mainnet, ChildIndex::ZERO);
        let pk = path
            .derive_pub_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(
            pk.to_string(),
            "xpub6ChXFWe26zthufCJbdF6uY3qHqfDj5C2TuBrNNxMBXuRedLp1YjWYqdXWMnn9eLzbWWZCqbi4Cdnes1SNgK9GRaBUcZPLyLEpPRi3dU3syV"
        );
        // Add correct expected value
    }

    #[test]
    fn test_index_const_path_derives_at_the_appended_path() {
        let seed = hex_conservative::decode_to_vec(HEX_SEED).unwrap();
        let index = ChildIndex::new_const(7);
        let child = Hardened(index);
        let full = DerivationPath::identity_registration_path(Mainnet, index);
        let root = IDENTITY_REGISTRATION_PATH_MAINNET;

        assert_eq!(root.append(child), full);
        assert_eq!(root.append_path(vec![child].into()), full);
        assert_eq!(
            root.derive_priv_ecdsa_for_master_seed(&seed, vec![child].into(), Mainnet).unwrap(),
            full.derive_priv_ecdsa_for_master_seed(&seed, Mainnet).unwrap()
        );
        assert_eq!(
            root.derive_pub_ecdsa_for_master_seed(&seed, vec![child].into(), Mainnet).unwrap(),
            full.derive_pub_ecdsa_for_master_seed(&seed, Mainnet).unwrap()
        );

        // Public derivation from the master public key needs a root without hardened levels.
        let normal_root = IndexConstPath {
            indexes: [Normal(ChildIndex::new_const(1))],
            reference: DerivationPathReference::Unknown,
            path_type: DerivationPathType::UNKNOWN,
        };
        let master =
            ExtendedPubKey::from_priv(&ExtendedPrivKey::new_master(Mainnet, &seed).unwrap());
        assert_eq!(
            normal_root
                .derive_pub_for_master_extended_public_key(
                    master,
                    vec![Normal(ChildIndex::new_const(2))].into(),
                )
                .unwrap(),
            master.derive_pub(&DerivationPath::from_str("m/1/2").unwrap()).unwrap()
        );
    }

    #[test]
    fn test_derive_priv_ecdsa_payment_change_key() {
        let path = DerivationPath::bip_44_payment_path(
            Network::Mainnet,
            ChildIndex::ZERO,
            true,
            ChildIndex::new_const(3),
        );
        let sk = path
            .derive_priv_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(sk.to_string(), "xprvA4FGorKLZVC4VT3Lf2UZS3hYZBpc8wGmmyyo5HPTUS8RcyX1yw2qHddBZVxn1u4NVduXDob1sKnx3d9e5wdY3VP8qibq7CgMqPhjUoV5G2K");
        // Add correct expected value
    }

    #[test]
    fn test_derive_priv_ecdsa_payment_main_key() {
        let path = DerivationPath::bip_44_payment_path(
            Network::Mainnet,
            ChildIndex::ZERO,
            false,
            ChildIndex::new_const(3),
        );
        let sk = path
            .derive_priv_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(sk.to_string(), "xprvA4F8hpkJuhhk4xqnnmY44WiVwUVPMdbF9VHE8vVmAiF6NyVXNmnyg5KnZF4VibNUuycJs6Dov4YBLm6bT2qGa81B5HHgqhUvixW2Qcgg5AE");
        // Add correct expected value
    }

    #[test]
    fn test_derive_pub_ecdsa_payment_change_key() {
        let path = DerivationPath::bip_44_payment_path(
            Network::Mainnet,
            ChildIndex::ZERO,
            true,
            ChildIndex::new_const(3),
        );
        let sk = path
            .derive_pub_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(
            sk.public_key.to_string(),
            "034c155580c961177c91eda529147d93ee5088b49a3d9462f8cd9943533ac2fbc8"
        ); // Add correct expected value
    }

    #[test]
    fn test_derive_pub_ecdsa_payment_external_key() {
        let path = DerivationPath::bip_44_payment_path(
            Network::Mainnet,
            ChildIndex::ZERO,
            false,
            ChildIndex::new_const(3),
        );
        let sk = path
            .derive_pub_ecdsa_for_master_seed(
                hex_conservative::decode_to_vec(HEX_SEED).unwrap().as_ref(),
                Network::Mainnet,
            )
            .unwrap();
        assert_eq!(
            sk.public_key.to_string(),
            "0251b09b90295c4c793e9452af0e14142c3406b67e864541149de708eb2d41d104"
        ); // Add correct expected value
    }

    #[test]
    fn test_to_priv_and_to_pub() {
        let seed = [0x42u8; 32];
        let network = Network::Testnet;

        let ext_priv = ExtendedPrivKey::new_master(network, &seed[..]).unwrap();

        // Test to_priv() method
        let priv_key = ext_priv.to_priv();
        assert!(priv_key.compressed);
        assert_eq!(priv_key.network, dashcore::Network::Testnet);
        assert_eq!(priv_key.inner, ext_priv.private_key);

        // Test to_pub() method
        let ext_pub = ExtendedPubKey::from_priv(&ext_priv);
        let pub_key = ext_pub.to_pub();
        assert!(pub_key.compressed);
        assert_eq!(pub_key.inner, ext_pub.public_key);

        // Verify the keys match
        let pub_from_priv = dashcore::PublicKey::from_private_key(&priv_key);
        assert_eq!(pub_key.inner, pub_from_priv.inner);
    }

    #[test]
    fn derivation_stops_at_depth_255() {
        let child = ChildNumber::Normal(ChildIndex::ZERO);
        let mut sk = ExtendedPrivKey::new_master(Mainnet, &[0x2a; 32]).unwrap();
        sk.depth = 254;
        let sk = sk.ckd_priv(child).unwrap();
        assert_eq!(sk.depth, 255);
        assert_eq!(sk.ckd_priv(child), Err(Error::MaxDepthExceeded));

        let pk = ExtendedPubKey::from_priv(&sk);
        assert_eq!(pk.ckd_pub(child), Err(Error::MaxDepthExceeded));
    }
}
