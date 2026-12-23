//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Errors of BLS operations.

#[cfg(feature = "bls")]
use thiserror::Error as ThisError;

/// Errors produced by BLS operations.
#[cfg(feature = "bls")]
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, ThisError)]
pub enum BlsError {
    /// Public key bytes are not a valid G1 point.
    #[error("Invalid BLS public key: {0}")]
    InvalidPublicKey(String),
    /// Signature bytes are not a valid G2 point.
    #[error("Invalid BLS signature: {0}")]
    InvalidSignature(String),
    /// Signature verification failed.
    #[error("BLS verification failed: {0}")]
    VerificationFailed(String),
    /// Secret key bytes are not a valid scalar.
    #[error("Invalid BLS secret key")]
    InvalidSecretKey,
    /// Tweak is not a valid scalar.
    #[error("Invalid BLS tweak")]
    InvalidTweak,
}
