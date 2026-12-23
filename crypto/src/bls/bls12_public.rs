//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS12-381 public keys.

#[cfg(feature = "bls")]
use dash_pkc::bls::{BlsScChia, BlsScIetf, BlsScheme as PkcScheme};
#[cfg(feature = "bls")]
use dash_pkc::bls12::Bls12PublicKey;
use dash_types::make_bytes;
use hex_conservative::DecodeFixedLengthBytesError;

#[cfg(feature = "bls")]
use super::scheme::reduce;
#[cfg(feature = "bls")]
use super::{BlsError, BlsScheme, BlsSigBytes};

/// Raw BLS public key length (G1 compressed).
pub const BLS_PK_LEN: usize = 48;

make_bytes! {
    /// BLS public key (48 bytes, unvalidated).
    BlsPkBytes, BLS_PK_LEN
}

impl BlsPkBytes {
    /// Pairs these bytes with `scheme`.
    #[cfg(feature = "bls")]
    pub fn as_scheme(self, scheme: BlsScheme) -> BlsPublicKey {
        BlsPublicKey {
            bytes: self,
            scheme,
        }
    }

    /// Reads these bytes from a hex string.
    pub fn from_hex(s: &str) -> Result<Self, DecodeFixedLengthBytesError> {
        Ok(Self::from_bytes(hex_conservative::decode_to_array(s)?))
    }

    /// Returns `true` when every byte is zero.
    pub fn is_zeroed(&self) -> bool {
        self.is_null()
    }
}

#[cfg(feature = "bincode")]
impl bincode::Encode for BlsPkBytes {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        bincode::Encode::encode(self.as_bytes(), encoder)
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for BlsPkBytes {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        <[u8; BLS_PK_LEN] as bincode::Decode<C>>::decode(decoder).map(Self::from_bytes)
    }
}

#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for BlsPkBytes {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        <Self as bincode::Decode<C>>::decode(decoder)
    }
}

/// A [`BlsPkBytes`] paired with the scheme to read it under.
#[cfg(feature = "bls")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlsPublicKey {
    bytes: BlsPkBytes,
    scheme: BlsScheme,
}

#[cfg(feature = "bls")]
impl BlsPublicKey {
    /// Adds `tweak * G` to the point, written back under the same scheme.
    ///
    /// # Errors
    ///
    /// Returns `InvalidPublicKey` when the bytes are not a G1 point, or
    /// `InvalidTweak` when the tweak is not a valid scalar.
    pub fn add_tweak(self, tweak: &[u8; 32]) -> Result<BlsPkBytes, BlsError> {
        let sum = match self.scheme {
            BlsScheme::Legacy => self
                .point::<BlsScChia>()?
                .add_tweak(&reduce(tweak)?)
                .map_err(|_| BlsError::InvalidTweak)?
                .to_bytes(),
            BlsScheme::Modern => self
                .point::<BlsScIetf>()?
                .add_tweak(&reduce(tweak)?)
                .map_err(|_| BlsError::InvalidTweak)?
                .to_bytes(),
        };

        Ok(BlsPkBytes::from_bytes(sum))
    }

    /// Checks the bytes are a point and writes it back under the same scheme.
    ///
    /// # Errors
    ///
    /// Returns `InvalidPublicKey` when the bytes are not a G1 point.
    pub fn canonicalize(self) -> Result<BlsPkBytes, BlsError> {
        self.reencode(self.scheme)
    }

    /// Re-encodes the same point under `to`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidPublicKey` when the bytes are not a G1 point under the
    /// scheme they were read with.
    pub fn reencode(self, to: BlsScheme) -> Result<BlsPkBytes, BlsError> {
        let bytes = match (self.scheme, to) {
            (BlsScheme::Legacy, BlsScheme::Legacy) => self.point::<BlsScChia>()?.to_bytes(),
            (BlsScheme::Legacy, BlsScheme::Modern) => self
                .point::<BlsScChia>()?
                .to_scheme::<BlsScIetf>()
                .map_err(|e| BlsError::InvalidPublicKey(e.to_string()))?
                .to_bytes(),
            (BlsScheme::Modern, BlsScheme::Legacy) => self
                .point::<BlsScIetf>()?
                .to_scheme::<BlsScChia>()
                .map_err(|e| BlsError::InvalidPublicKey(e.to_string()))?
                .to_bytes(),
            (BlsScheme::Modern, BlsScheme::Modern) => self.point::<BlsScIetf>()?.to_bytes(),
        };

        Ok(BlsPkBytes::from_bytes(bytes))
    }

    /// Verifies `signature` over a 32-byte message digest.
    ///
    /// The signature is read under this same scheme.
    ///
    /// # Errors
    ///
    /// Returns `InvalidPublicKey` or `InvalidSignature` when either side is
    /// not a curve point, or `VerificationFailed` when it does not verify.
    pub fn verify(self, digest: &[u8; 32], signature: &BlsSigBytes) -> Result<(), BlsError> {
        match self.scheme {
            BlsScheme::Legacy => self
                .point::<BlsScChia>()?
                .verify_digest(digest, &signature.as_scheme(self.scheme).point::<BlsScChia>()?),
            BlsScheme::Modern => self
                .point::<BlsScIetf>()?
                .verify_digest(digest, &signature.as_scheme(self.scheme).point::<BlsScIetf>()?),
        }
        .map_err(|_| BlsError::VerificationFailed("signature did not verify".to_string()))
    }

    /// Reads the key in its own encoding and carries it to `S`.
    pub(super) fn carry_to<S: PkcScheme>(self) -> Result<Bls12PublicKey<S>, BlsError> {
        match self.scheme {
            BlsScheme::Legacy => self.point::<BlsScChia>()?.to_scheme::<S>(),
            BlsScheme::Modern => self.point::<BlsScIetf>()?.to_scheme::<S>(),
        }
        .map_err(|e| BlsError::InvalidPublicKey(e.to_string()))
    }

    fn point<S: PkcScheme>(self) -> Result<Bls12PublicKey<S>, BlsError> {
        Bls12PublicKey::<S>::from_bytes(self.bytes.as_bytes())
            .map_err(|e| BlsError::InvalidPublicKey(e.to_string()))
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use super::*;
    use crate::tests::bls12::*;

    #[test]
    fn test_real_operator_key_compatibility() {
        // Test modern format deserialization
        for (i, key_bytes) in OPERATOR_KEYS.iter().enumerate() {
            let pk = BlsPkBytes::from_bytes(*key_bytes).as_scheme(BlsScheme::Modern).canonicalize();
            assert!(pk.is_ok(), "Modern format deserialization failed for key {}", i);
        }
    }

    #[test]
    fn test_verify_secure_with_real_operators() {
        // Real operator keys for testing the secure aggregate API
        let operator_keys = OPERATOR_KEYS.map(BlsPkBytes::from_bytes);

        for key in &operator_keys {
            assert!(key.as_scheme(BlsScheme::Modern).canonicalize().is_ok());
        }

        // Note: For a complete test, we would need the actual commitment hash and aggregated signature
        // from the quorum formation process. This test verifies the API works with real keys.
        println!(
            "Successfully parsed {} real operator keys for verify_secure",
            operator_keys.len()
        );
    }

    #[test]
    fn debug_chainlock_verification() {
        // Try both schemes for the quorum key
        let key = BlsPkBytes::from_bytes(QUORUM_PUBKEY);
        println!("Trying modern scheme for quorum key...");
        let pk_modern = key.as_scheme(BlsScheme::Modern).canonicalize();
        println!("Modern scheme result: {:?}", pk_modern.is_ok());

        println!("\nTrying legacy scheme for quorum key...");
        let pk_legacy = key.as_scheme(BlsScheme::Legacy).canonicalize();
        println!("Legacy scheme result: {:?}", pk_legacy.is_ok());

        // Whichever reads, the signature is checked under the same scheme
        for scheme in [BlsScheme::Modern, BlsScheme::Legacy] {
            let verified = key
                .as_scheme(scheme)
                .verify(&CHAINLOCK_BLOCK_HASH, &BlsSigBytes::from_bytes(CHAINLOCK_SIG));
            println!("{:?} verification: {:?}", scheme, verified.is_ok());
        }
    }

    #[test]
    fn test_legacy_format_detection() {
        // Test the ability to detect and handle legacy format keys
        // Note: To properly test this, we need actual legacy format keys from older blocks
        // The detection logic should try legacy format when modern format fails

        let test_key = BlsPkBytes::from_bytes(OPERATOR_KEYS[0]);

        // Try modern format first
        let modern_result = test_key.as_scheme(BlsScheme::Modern).canonicalize();

        // If modern fails, try legacy
        if modern_result.is_err() {
            let legacy_result = test_key.as_scheme(BlsScheme::Legacy).canonicalize();
            println!("Key requires legacy format: {}", legacy_result.is_ok());
        } else {
            println!("Key uses modern format");
        }
    }
}
