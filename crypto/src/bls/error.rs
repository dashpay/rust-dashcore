//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Errors of BLS operations.

#[cfg(feature = "bls")]
use dash_pkc::bls::BlsError as PkcBlsError;
#[cfg(feature = "bls")]
use thiserror::Error as ThisError;

/// Errors produced by BLS operations.
#[cfg(feature = "bls")]
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, ThisError)]
pub enum BlsError {
    /// Public key bytes are not a valid curve point.
    #[error("Invalid BLS public key: {0}")]
    InvalidPublicKey(String),
    /// Signature bytes are not a valid curve point.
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
    /// Paired input counts differ.
    #[error("Paired input counts differ")]
    CountMismatch,
    /// Envelope does not authenticate under this key.
    #[error("Envelope does not authenticate under this key")]
    DecryptFailed,
    /// A message repeats in a distinct-message aggregate.
    #[error("Repeated message in a distinct-message aggregate")]
    DuplicateMessage,
    /// A share id repeats in a recovery set.
    #[error("Duplicate share id in recovery set")]
    DuplicateShareId,
    /// No items were given to aggregate.
    #[error("No items provided for aggregation")]
    EmptyAggregation,
    /// Random source failed.
    #[error("Random source failed")]
    EntropyUnavailable,
    /// Envelope encodes past its size bound.
    #[error("Envelope encodes past its size bound")]
    EnvelopeTooLarge,
    /// Recipient index is past the end of the message.
    #[error("Recipient index past the end of the message")]
    IndexOutOfRange,
    /// Recipient index is above the supported maximum.
    #[error("Recipient index above the supported maximum")]
    IndexTooLarge,
    /// Fewer than two master keys to evaluate a share.
    #[error("Fewer than two master keys to evaluate a share")]
    InsufficientCoefficients,
    /// Not enough shares to recover.
    #[error("Not enough shares to recover")]
    InsufficientShares,
    /// Ciphertext is too short or not a whole number of cipher blocks.
    #[error("Ciphertext is too short or not a whole number of cipher blocks")]
    InvalidCiphertextLength,
    /// Initialisation vector seed is all zeroes.
    #[error("Initialisation vector seed is all zeroes")]
    InvalidIvSeed,
    /// Input keying material is shorter than 32 bytes.
    #[error("Input keying material too short")]
    InvalidKeyMaterial,
    /// Plaintext is empty or not a whole number of cipher blocks.
    #[error("Plaintext is empty or not a whole number of cipher blocks")]
    InvalidPlaintextLength,
    /// Threshold is below 2, exceeds the id count, or no ids were given.
    #[error("Threshold is below 2, exceeds id count or no ids supplied")]
    InvalidThreshold,
    /// Input reduces to zero in the scalar field.
    #[error("Input reduces to zero in the scalar field")]
    ZeroScalar,
}

#[cfg(feature = "bls")]
impl From<PkcBlsError> for BlsError {
    fn from(e: PkcBlsError) -> Self {
        match e {
            PkcBlsError::InvalidPublicKey => Self::InvalidPublicKey(e.to_string()),
            PkcBlsError::InvalidSignature => Self::InvalidSignature(e.to_string()),
            PkcBlsError::VerifyFailed => Self::VerificationFailed(e.to_string()),
            PkcBlsError::InvalidSecretKey => Self::InvalidSecretKey,
            PkcBlsError::InvalidTweak => Self::InvalidTweak,
            PkcBlsError::CountMismatch => Self::CountMismatch,
            PkcBlsError::DecryptFailed => Self::DecryptFailed,
            PkcBlsError::DuplicateMessage => Self::DuplicateMessage,
            PkcBlsError::DuplicateShareId => Self::DuplicateShareId,
            PkcBlsError::EmptyAggregation => Self::EmptyAggregation,
            PkcBlsError::EntropyUnavailable => Self::EntropyUnavailable,
            PkcBlsError::EnvelopeTooLarge => Self::EnvelopeTooLarge,
            PkcBlsError::IndexOutOfRange => Self::IndexOutOfRange,
            PkcBlsError::IndexTooLarge => Self::IndexTooLarge,
            PkcBlsError::InsufficientCoefficients => Self::InsufficientCoefficients,
            PkcBlsError::InsufficientShares => Self::InsufficientShares,
            PkcBlsError::InvalidCiphertextLength => Self::InvalidCiphertextLength,
            PkcBlsError::InvalidIvSeed => Self::InvalidIvSeed,
            PkcBlsError::InvalidKeyMaterial => Self::InvalidKeyMaterial,
            PkcBlsError::InvalidPlaintextLength => Self::InvalidPlaintextLength,
            PkcBlsError::InvalidThreshold => Self::InvalidThreshold,
            PkcBlsError::ZeroScalar => Self::ZeroScalar,
        }
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use super::{BlsError, PkcBlsError};

    #[test_case::test_case(
        PkcBlsError::InvalidPublicKey,
        BlsError::InvalidPublicKey("invalid public key bytes".to_string());
        "a variant carrying its message"
    )]
    #[test_case::test_case(
        PkcBlsError::VerifyFailed,
        BlsError::VerificationFailed("signature verification failed".to_string());
        "a variant under another name"
    )]
    #[test_case::test_case(PkcBlsError::InsufficientShares, BlsError::InsufficientShares; "a variant of the same name")]
    fn pkc_errors_lift_to_their_counterparts(from: PkcBlsError, to: BlsError) {
        assert_eq!(BlsError::from(from), to);
    }
}
