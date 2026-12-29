//! Message signing exactly as Dash Core does it (`signmessage`, `signmessagewithprivkey`,
//! `verifymessage`).
//!
//! A signature is 65 bytes, base64 encoded: a header byte `27 + recovery id (+ 4 when the key
//! is compressed)`, then `r ‖ s`, over
//! `SHA256d(ser("DarkCoin Signed Message:\n") ‖ ser(message))`, where `ser` is a CompactSize
//! length followed by the bytes. Messages are byte strings, as in Core.
//!
//! `dashcore::sign_message` also reads such signatures, but by its own rules for base64 and the
//! header byte. Where the verdict has to be Core's, use this module.
//!
//! Core citations are to `src/` at v24.0.7.

use dashcore::address::{Address, NetworkUnchecked, Payload};
use dashcore::consensus::encode::{Encodable, VarInt};
use dashcore::ecdsa::{EcdsaPublicKey, EcdsaRecSignature, EcdsaSecretKey, ECDSA_REC_SIG_LEN};
use dashcore::{Network, PublicKey};
use dashcore_hashes::{sha256d, HashEngine};

use crate::crypto::CryptoError;

/// The text every signed message is prefixed with (`util/message.cpp`, `MESSAGE_MAGIC`).
pub const MESSAGE_MAGIC: &[u8] = b"DarkCoin Signed Message:\n";

/// Header byte of recovery id 0 with an uncompressed key.
const HEADER_BASE: u8 = 27;
/// Added to the header byte when the key is compressed.
const HEADER_COMPRESSED: u8 = 4;

/// The outcome of [`verify_message`], one to one with Core's `MessageVerificationResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageVerificationResult {
    /// The address does not decode for the network (RPC -5 "Invalid address").
    InvalidAddress,
    /// The address is not P2PKH (RPC -3 "Address does not refer to key").
    AddressNoKey,
    /// The signature is not strict base64 (RPC -3 "Malformed base64 encoding").
    MalformedSignature,
    /// No public key could be recovered (the RPC returns `false`).
    PubkeyNotRecovered,
    /// Another key made the signature (the RPC returns `false`).
    NotSigned,
    /// The key behind the address signed this message.
    Ok,
}

/// Why a wallet could not sign a message.
///
/// Each variant maps to the Dash Core RPC error noted beside it. No variant carries an
/// input byte.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignMessageError {
    /// The manager holds no wallet with this ID.
    #[error("wallet not found")]
    WalletNotFound,
    /// Core -5: the address belongs to another network.
    #[error("address is not valid for the wallet's network")]
    InvalidAddress,
    /// Core -3: the address is not P2PKH.
    #[error("address does not refer to a key")]
    AddressNoKey,
    /// Core -4: the wallet does not hold the secret key of this address.
    #[error("the secret key of this address is not available")]
    KeyNotAvailable,
    /// The wallet's secrets cannot be used: they are locked (Core -13), or the stored key is
    /// corrupt.
    #[error(transparent)]
    Locked(#[from] CryptoError),
}

/// The hash a message signature covers (`util/message.cpp`, `MessageHash`).
pub fn message_hash(message: &[u8]) -> sha256d::Hash {
    let mut engine = sha256d::Hash::engine();
    for part in [MESSAGE_MAGIC, message] {
        VarInt(part.len() as u64).consensus_encode(&mut engine).expect("engines don't error");
        engine.input(part);
    }
    sha256d::Hash::from_engine(engine)
}

/// Signs `message`, as Core's `MessageSign`: the base64 of [`sign_message_compact`], 88
/// characters.
pub fn sign_message(key: &EcdsaSecretKey, compressed: bool, message: &[u8]) -> String {
    encode_base64(&sign_message_compact(key, compressed, message))
}

/// Signs `message`, as Core's `CKey::SignCompact` (`key.cpp`): an RFC 6979 nonce without
/// extra entropy, so the signature is deterministic. `compressed` says which public key
/// encoding, and so which address, the signature speaks for.
pub fn sign_message_compact(
    key: &EcdsaSecretKey,
    compressed: bool,
    message: &[u8],
) -> [u8; ECDSA_REC_SIG_LEN] {
    let mut signature = key.sign_recoverable(message_hash(message).as_byte_array()).to_bytes();
    let recovery_id = (signature[0] - HEADER_BASE) & 3;
    signature[0] = HEADER_BASE
        + recovery_id
        + if compressed {
            HEADER_COMPRESSED
        } else {
            0
        };
    signature
}

/// Checks that the key behind `address` signed `message`, with the checks, order and verdicts
/// of Core's `MessageVerify` (`util/message.cpp`). Defined for every input.
pub fn verify_message(
    address: &str,
    signature: &str,
    message: &[u8],
    network: Network,
) -> MessageVerificationResult {
    let Some(address) = decode_address(address, network) else {
        return MessageVerificationResult::InvalidAddress;
    };
    let Payload::PubkeyHash(signer) = address.payload() else {
        return MessageVerificationResult::AddressNoKey;
    };
    let Some(signature) = decode_base64_core(signature) else {
        return MessageVerificationResult::MalformedSignature;
    };
    let Some(pubkey) = recover_compact(&signature, &message_hash(message)) else {
        return MessageVerificationResult::PubkeyNotRecovered;
    };
    if pubkey.pubkey_hash() != *signer {
        return MessageVerificationResult::NotSigned;
    }
    MessageVerificationResult::Ok
}

/// Recovers the key that made a compact signature over `hash`, as Core's
/// `CPubKey::RecoverCompact` (`pubkey.cpp`).
///
/// Core reads the header without a range check: the recovery id is `(header - 27) & 3` and the
/// key is compressed when bit 2 of `header - 27` is set, for all 256 header bytes.
pub fn recover_compact(signature: &[u8], hash: &sha256d::Hash) -> Option<PublicKey> {
    let mut signature = <[u8; ECDSA_REC_SIG_LEN]>::try_from(signature).ok()?;
    let flags = signature[0].wrapping_sub(HEADER_BASE) & 7;
    signature[0] = HEADER_BASE + flags;
    let signature = EcdsaRecSignature::from(signature);
    Some(PublicKey {
        inner: EcdsaPublicKey::recover(hash.as_byte_array(), &signature).ok()?,
        compressed: flags & HEADER_COMPRESSED != 0,
    })
}

/// `DecodeDestination` for one network. Core's base58 decoder skips C-locale whitespace around
/// the string (`base58.cpp`, `DecodeBase58`); [`Address`]'s parser does not.
fn decode_address(address: &str, network: Network) -> Option<Address> {
    address
        .trim_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .parse::<Address<NetworkUnchecked>>()
        .ok()?
        .require_network(network)
        .ok()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padded standard base64 (`util/strencodings.cpp`, `EncodeBase64`).
pub(crate) fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let group = chunk.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        let group = group << (8 * (3 - chunk.len()));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(BASE64[(group >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

/// Decodes base64 exactly as Core's `DecodeBase64` (`util/strencodings.cpp`): the length must
/// be a multiple of four, up to two trailing `=` are dropped without counting them against the
/// data, every other character must be in the standard alphabet, and the bits left over after
/// the last whole byte must be fewer than six and zero.
pub fn decode_base64_core(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut chars = s.as_bytes();
    for _ in 0..2 {
        chars = chars.strip_suffix(b"=").unwrap_or(chars);
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in chars {
        let value = BASE64.iter().position(|b| b == c)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 6 && acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_every_tail_length() {
        for (bytes, text) in [
            (&b""[..], ""),
            (b"\0", "AA=="),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"\xfb\xff\xfe\xff", "+//+/w=="),
        ] {
            assert_eq!(encode_base64(bytes), text);
            assert_eq!(decode_base64_core(text).as_deref(), Some(bytes), "{text}");
        }
    }

    #[test]
    fn errors_carry_no_input() {
        assert_eq!(SignMessageError::from(CryptoError::Locked).to_string(), "wallet is locked");
        assert_eq!(
            SignMessageError::KeyNotAvailable.to_string(),
            "the secret key of this address is not available"
        );
    }
}
