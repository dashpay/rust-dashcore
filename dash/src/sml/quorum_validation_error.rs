#[cfg(feature = "bincode")]
use bincode::{Decode, Encode};
use thiserror::Error;

use crate::prelude::CoreBlockHeight;
use crate::sml::error::SmlError;
use crate::sml::llmq_type::LLMQType;
use crate::{BlockHash, QuorumHash};

/// Persisted statuses encode this enum by variant index, so new variants go at the end.
#[derive(Debug, Error, Clone, Ord, PartialOrd, PartialEq, Hash, Eq)]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum QuorumValidationError {
    #[error("Required block not present: {0} ({1})")]
    RequiredBlockNotPresent(BlockHash, String),

    #[error("Required masternode list not present at block height {0}")]
    RequiredMasternodeListNotPresent(CoreBlockHeight),

    #[error("Required chain lock not present at block height {0}, block hash: {1}")]
    RequiredChainLockNotPresent(CoreBlockHeight, BlockHash),

    /// Kept so persisted `Invalid` statuses still decode. Nothing produces it.
    #[error("Required rotated chain lock sigs not present for masternode diff block hash: {0}")]
    RequiredRotatedChainLockSigsNotPresent(BlockHash),

    #[error("Insufficient signers: required {required}, found {found}")]
    InsufficientSigners {
        required: u64,
        found: u64,
    },

    #[error("Insufficient valid members: required {required}, found {found}")]
    InsufficientValidMembers {
        required: u64,
        found: u64,
    },

    #[error(
        "Mismatched bitset lengths: signers length {signers_len}, valid members length {valid_members_len}"
    )]
    MismatchedBitsetLengths {
        signers_len: usize,
        valid_members_len: usize,
    },

    #[error("Invalid quorum public key")]
    InvalidQuorumPublicKey,

    #[error("Invalid BLS public key: {0}")]
    InvalidBLSPublicKey(String),

    #[error("Invalid BLS signature: {0}")]
    InvalidBLSSignature(String),

    #[error("Invalid quorum signature")]
    InvalidQuorumSignature,

    #[error("Invalid final signature")]
    InvalidFinalSignature,

    #[error("All commitment aggregated signature not valid: {0}")]
    AllCommitmentAggregatedSignatureNotValid(String),

    #[error("Threshold signature not valid: {0}")]
    ThresholdSignatureNotValid(String),

    #[error("Required snapshot not present {0}")]
    RequiredSnapshotNotPresent(BlockHash),

    #[error("Simplified masternode list error {0}")]
    SMLError(SmlError),

    #[error("Required quorum index not present for quorum hash: {0}")]
    RequiredQuorumIndexNotPresent(QuorumHash),

    #[error("Invalid quorum index {index} for quorum hash: {quorum_hash}")]
    InvalidQuorumIndex {
        quorum_hash: QuorumHash,
        index: i16,
    },

    #[error("Cycle base height {0} is below the history a rotated quorum reconstruction needs")]
    CycleBaseHeightTooLow(CoreBlockHeight),

    #[error("Corrupted code execution: {0}")]
    CorruptedCodeExecution(String),
    #[error("Expected only rotated quorums, but got quorum {0} of type {1}")]
    ExpectedOnlyRotatedQuorums(QuorumHash, LLMQType),

    /// A QRInfo's active-set commitment that the list at `block_hash`, the
    /// requested block, does not hold with the same entry hash.
    #[error(
        "Commitment for quorum {quorum_hash} is not in the masternode list at block {block_hash}"
    )]
    CommitmentNotInList {
        quorum_hash: QuorumHash,
        block_hash: BlockHash,
    },

    /// A QRInfo's active-set commitment of another type than the network's InstantSend
    /// DIP24 type. An honest peer serves one only to a devnet client set to the wrong type.
    #[error(
        "QRInfo quorum {quorum_hash} is of type {served}, but this network's InstantSend DIP24 type is {expected}. On a devnet, configure the type the devnet runs"
    )]
    UnexpectedRotationQuorumType {
        quorum_hash: QuorumHash,
        expected: LLMQType,
        served: LLMQType,
    },

    /// A commitment whose `signers` bits do not each resolve to a distinct quorum member.
    #[error("Commitment sets {set} signers bits, but they resolve to {resolved} distinct members")]
    UnresolvedSigners {
        set: u64,
        resolved: u64,
    },

    /// A commitment that sets `valid_members` bits beyond the last quorum member.
    #[error("Commitment sets {set} valid members bits, but only {resolved} resolve to a member")]
    UnresolvedValidMembers {
        set: u64,
        resolved: u64,
    },

    #[error("Invalid quorum snapshot bitmap or skip list")]
    InvalidQuorumSnapshot,
}

impl From<SmlError> for QuorumValidationError {
    fn from(value: SmlError) -> Self {
        QuorumValidationError::SMLError(value)
    }
}

#[cfg(feature = "bls")]
impl From<crate::bls_sig_utils::BlsError> for QuorumValidationError {
    fn from(e: crate::bls_sig_utils::BlsError) -> Self {
        use crate::bls_sig_utils::BlsError;

        match e {
            BlsError::InvalidPublicKey(s) => Self::InvalidBLSPublicKey(s),
            BlsError::InvalidSignature(s) => Self::InvalidBLSSignature(s),
            BlsError::InvalidSecretKey => {
                Self::InvalidBLSPublicKey("invalid secret key".to_string())
            }
            BlsError::InvalidTweak => Self::InvalidBLSPublicKey("invalid tweak".to_string()),
            BlsError::VerificationFailed(s) => Self::ThresholdSignatureNotValid(s),
            e => Self::CorruptedCodeExecution(e.to_string()),
        }
    }
}
