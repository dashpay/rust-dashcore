//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS12-381 secret keys.

#[cfg(feature = "bls")]
use dash_pkc::bls::{BlsScChia, BlsScIetf, BlsScheme as PkcScheme};
#[cfg(feature = "bls")]
use dash_pkc::bls12::Bls12SecretKey;
use dash_types::make_sbytes;

#[cfg(feature = "bls")]
use super::scheme::reduce;
#[cfg(feature = "bls")]
use super::{BlsError, BlsPkBytes, BlsScheme, BlsSigBytes};

/// Raw BLS secret key length (big-endian scalar).
pub const BLS_SK_LEN: usize = 32;

make_sbytes! {
    /// BLS secret key bytes (32 big-endian bytes, unvalidated).
    BlsSkBytes, BLS_SK_LEN
}

#[cfg(feature = "bls")]
impl BlsSkBytes {
    /// Pairs these bytes with `scheme`.
    pub fn as_scheme(&self, scheme: BlsScheme) -> BlsSecretKey<'_> {
        BlsSecretKey {
            bytes: self,
            scheme,
        }
    }
}

/// A [`BlsSkBytes`] paired with the scheme to operate under.
#[cfg(feature = "bls")]
#[derive(Clone, Copy, Debug)]
pub struct BlsSecretKey<'a> {
    bytes: &'a BlsSkBytes,
    scheme: BlsScheme,
}

#[cfg(feature = "bls")]
impl BlsSecretKey<'_> {
    /// Adds `tweak` to the scalar, for hardened derivation.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSecretKey` when the bytes are not a valid scalar, or
    /// `InvalidTweak` when the tweak or the sum is not one.
    pub fn add_tweak(self, tweak: &[u8; 32]) -> Result<BlsSkBytes, BlsError> {
        let sum = match self.scheme {
            BlsScheme::Legacy => *self
                .scalar::<BlsScChia>()?
                .add_tweak(&reduce(tweak)?)
                .map_err(|_| BlsError::InvalidTweak)?
                .to_bytes(),
            BlsScheme::Modern => *self
                .scalar::<BlsScIetf>()?
                .add_tweak(&reduce(tweak)?)
                .map_err(|_| BlsError::InvalidTweak)?
                .to_bytes(),
        };

        Ok(BlsSkBytes::from_bytes(sum))
    }

    /// Reduces the scalar modulo the group order and writes it back.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSecretKey` when the bytes cannot be reduced.
    pub fn canonicalize(self) -> Result<BlsSkBytes, BlsError> {
        reduce(self.bytes.as_bytes())
            .map(BlsSkBytes::from_bytes)
            .map_err(|_| BlsError::InvalidSecretKey)
    }

    /// Derives the public key, written under the scheme.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSecretKey` when the bytes are not a valid scalar.
    pub fn public_key(self) -> Result<BlsPkBytes, BlsError> {
        match self.scheme {
            BlsScheme::Legacy => {
                Ok(BlsPkBytes::from_bytes(self.scalar::<BlsScChia>()?.public_key().to_bytes()))
            }
            BlsScheme::Modern => {
                Ok(BlsPkBytes::from_bytes(self.scalar::<BlsScIetf>()?.public_key().to_bytes()))
            }
        }
    }

    /// Signs a 32-byte message digest, written under the scheme.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSecretKey` when the bytes are not a valid scalar.
    pub fn sign_digest(self, digest: &[u8; 32]) -> Result<BlsSigBytes, BlsError> {
        let signature = match self.scheme {
            BlsScheme::Legacy => self.scalar::<BlsScChia>()?.sign_digest(digest).to_bytes(),
            BlsScheme::Modern => self.scalar::<BlsScIetf>()?.sign_digest(digest).to_bytes(),
        };

        Ok(BlsSigBytes::from_bytes(signature))
    }

    fn scalar<S: PkcScheme>(self) -> Result<Bls12SecretKey<S>, BlsError> {
        Bls12SecretKey::<S>::from_bytes(self.bytes.as_bytes())
            .map_err(|_| BlsError::InvalidSecretKey)
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use super::*;
    use crate::tests::bls12::*;

    #[test]
    fn a_digest_signature_verifies_against_its_key_and_digest() {
        let secret = BlsSkBytes::from_bytes([1; BLS_SK_LEN]);
        for scheme in [BlsScheme::Modern, BlsScheme::Legacy] {
            let key = secret.as_scheme(scheme);
            let signature = key.sign_digest(&CHAINLOCK_BLOCK_HASH).unwrap();
            let public_key = key.public_key().unwrap().as_scheme(scheme);
            assert!(public_key.verify(&CHAINLOCK_BLOCK_HASH, &signature).is_ok());
            assert!(public_key.verify(&[0; 32], &signature).is_err());
        }
        let invalid = BlsSkBytes::from_bytes([0xff; BLS_SK_LEN]);
        assert_eq!(
            invalid.as_scheme(BlsScheme::Modern).sign_digest(&[0; 32]),
            Err(BlsError::InvalidSecretKey)
        );
    }
}
