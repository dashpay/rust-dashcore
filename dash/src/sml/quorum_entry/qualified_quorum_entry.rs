use crate::bls_sig_utils::BLSSignature;
use crate::hash_types::{QuorumCommitmentHash, QuorumEntryHash};
use crate::transaction::special_transaction::quorum_commitment::QuorumEntry;
#[cfg(feature = "bincode")]
use bincode::{Decode, Encode};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
#[allow(clippy::large_enum_variant)]
pub enum VerifyingChainLockSignaturesType {
    Rotating([BLSSignature; 4]),
    NonRotating(BLSSignature),
}

/// A quorum entry with its computed commitment and entry hashes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub struct QualifiedQuorumEntry {
    /// The underlying quorum entry
    pub quorum_entry: QuorumEntry,
    /// The computed hash of the quorum commitment.
    pub commitment_hash: QuorumCommitmentHash,
    /// The computed hash of the quorum entry.
    pub entry_hash: QuorumEntryHash,
    /// The chain lock signature that can be used for the quorum entry
    pub verifying_chain_lock_signature: Option<VerifyingChainLockSignaturesType>,
}

impl From<QuorumEntry> for QualifiedQuorumEntry {
    fn from(value: QuorumEntry) -> Self {
        let commitment_hash = value.calculate_commitment_hash();
        let entry_hash = value.calculate_entry_hash();
        QualifiedQuorumEntry {
            quorum_entry: value,
            commitment_hash,
            entry_hash,
            verifying_chain_lock_signature: None,
        }
    }
}
