use std::collections::{BTreeMap, BTreeSet};

use crate::error::StorageResult;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::BlockHeaderStorage;
use dashcore::bls_sig_utils::BlsScheme;
use dashcore::network::message_qrinfo::QuorumSnapshot;
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::QUORUM_MEMBER_LIST_OFFSET;
use dashcore::sml::masternode_list_entry::qualified_masternode_list_entry::QualifiedMasternodeListEntry;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::sml::quorum_entry::quorum_modifier_type::LLMQModifierType;
use dashcore::sml::quorum_validation_error::QuorumValidationError;
use dashcore::{BlockHash, QuorumHash};

impl<H: BlockHeaderStorage> MasternodeListEngine<H> {
    /// [`Self::validate_quorum_at`] at the height the header chain holds for the quorum's block.
    pub(super) async fn validate_quorum(
        &self,
        quorum: &QualifiedQuorumEntry,
    ) -> StorageResult<Result<(), QuorumValidationError>> {
        let height = self.height_of(&quorum.quorum_entry.quorum_hash).await?;
        Ok(self.validate_quorum_at(quorum, height))
    }

    /// Validates a non-rotating quorum against the members the list at its
    /// work block selects (DIP-6), under that block's coinbase ChainLock as
    /// Dash Core reads it (`GetHashModifierFromWorkBlock`,
    /// `src/llmq/utils.cpp:87-97`), not the `quorumsCLSigs` value of a diff.
    fn validate_quorum_at(
        &self,
        quorum: &QualifiedQuorumEntry,
        height: Option<CoreBlockHeight>,
    ) -> Result<(), QuorumValidationError> {
        quorum.quorum_entry.validate_structure(self.network)?;
        let quorum_hash = quorum.quorum_entry.quorum_hash;
        let height = height.ok_or_else(|| {
            QuorumValidationError::RequiredBlockNotPresent(quorum_hash, "quorum height".to_string())
        })?;
        let work_height = height.saturating_sub(QUORUM_MEMBER_LIST_OFFSET);
        let masternode_list = self
            .masternode_lists
            .get(&work_height)
            .ok_or(QuorumValidationError::RequiredMasternodeListNotPresent(work_height))?;
        let Some(chain_lock) = self.work_block_chain_lock(work_height, &masternode_list.block_hash)
        else {
            return Err(QuorumValidationError::RequiredChainLockNotPresent(
                work_height,
                masternode_list.block_hash,
            ));
        };
        // A coinbase carries a ChainLock only from version 3, which Dash Core
        // accepts only once v20 is active at its block (`src/evo/cbtx.cpp:40-43`),
        // so the v20 height check below always passes for one.
        let quorum_modifier_type = LLMQModifierType::new_quorum_modifier_type(
            quorum.quorum_entry.llmq_type,
            masternode_list.block_hash,
            work_height,
            chain_lock,
            self.network,
        )?;
        let members: Vec<_> = masternode_list.valid_masternodes_for_quorum(
            quorum,
            quorum_modifier_type,
            self.network,
        );
        validate_signed_by(quorum, &members)
    }

    /// The status of each rotated quorum, by quorum hash.
    pub(super) async fn rotated_quorum_statuses(
        &self,
        quorums: &[&QualifiedQuorumEntry],
        snapshots: &BTreeMap<BlockHash, QuorumSnapshot>,
    ) -> StorageResult<BTreeMap<QuorumHash, LLMQEntryVerificationStatus>> {
        let members = self.find_rotated_masternodes_for_quorums(quorums, snapshots).await?;
        Ok(quorums
            .iter()
            .zip(members)
            .map(|(quorum, members)| {
                let quorum_hash = quorum.quorum_entry.quorum_hash;
                let result = quorum.quorum_entry.validate_structure(self.network).and_then(|()| {
                    if !quorum.quorum_entry.llmq_type.is_rotating_quorum_type() {
                        return Err(QuorumValidationError::ExpectedOnlyRotatedQuorums(
                            quorum_hash,
                            quorum.quorum_entry.llmq_type,
                        ));
                    }
                    validate_signed_by(quorum, &members?)
                });
                let status = match result {
                    Ok(()) => LLMQEntryVerificationStatus::Verified,
                    Err(e) => e.into(),
                };
                (quorum_hash, status)
            })
            .collect())
    }
}

/// Checks that the bitsets of `quorum` match its `members`, then its signatures against the
/// members that signed it.
fn validate_signed_by(
    quorum: &QualifiedQuorumEntry,
    members: &[&QualifiedMasternodeListEntry],
) -> Result<(), QuorumValidationError> {
    // Dash Core requires both bitsets to be clear beyond the last member.
    let entry = &quorum.quorum_entry;
    let count = |bits: &[bool]| bits.iter().filter(|&&bit| bit).count() as u64;
    if entry.valid_members.iter().skip(members.len()).any(|&bit| bit) {
        return Err(QuorumValidationError::UnresolvedValidMembers {
            set: count(&entry.valid_members),
            resolved: count(&entry.valid_members[..members.len()]),
        });
    }

    // The DKG in Dash Core gives each masternode one member index, so a commitment sets at most
    // one `signers` bit per masternode. `CFinalCommitment::Verify` does not check this.
    let signers = members
        .iter()
        .zip(&entry.signers)
        .filter_map(|(member, signed)| signed.then_some(&member.masternode_list_entry));
    let registrations: BTreeSet<_> = signers.clone().map(|mn| mn.pro_reg_tx_hash).collect();
    let set = count(&entry.signers);
    let resolved = registrations.len() as u64;
    if resolved < set {
        return Err(QuorumValidationError::UnresolvedSigners {
            set,
            resolved,
        });
    }
    quorum.validate(signers, BlsScheme::Modern)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::sml_engine::test_support::{quorum_entry, TestEngine};
    use dashcore::bls_sig_utils::{BLSPublicKey, BLSSignature};
    use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
    use dashcore::sml::llmq_type::LLMQType;
    use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
    use dashcore::Network;

    fn rotating_quorum(
        quorum_hash: QuorumHash,
        quorum_index: i16,
        valid_structure: bool,
    ) -> QualifiedQuorumEntry {
        let mut entry =
            quorum_entry(LLMQType::LlmqtypeTestDIP0024, quorum_hash, Some(quorum_index));
        if valid_structure {
            entry.signers = vec![true; 4];
            entry.valid_members = vec![true; 4];
            entry.quorum_public_key = BLSPublicKey::from([1; 48]);
            entry.threshold_sig = BLSSignature::from([1; 96]);
            entry.all_commitment_aggregated_signature = BLSSignature::from([1; 96]);
        }
        entry.into()
    }

    #[tokio::test]
    async fn rotation_cycle_statuses_classify_infra_error_as_skipped_and_preserve_invalid() {
        let engine = TestEngine::empty(Network::Testnet);

        let broken_hash = QuorumHash::from_byte_array([1; 32]);
        let unknown_hash = QuorumHash::from_byte_array([2; 32]);
        let second_unknown_hash = QuorumHash::from_byte_array([3; 32]);
        let broken = rotating_quorum(broken_hash, 0, false);
        let unknown_block = rotating_quorum(unknown_hash, 1, true);
        let second_unknown_block = rotating_quorum(second_unknown_hash, 2, true);

        let statuses = engine
            .rotated_quorum_statuses(
                &[&broken, &unknown_block, &second_unknown_block],
                &BTreeMap::new(),
            )
            .await
            .unwrap();

        assert!(
            matches!(statuses.get(&broken_hash), Some(LLMQEntryVerificationStatus::Invalid(_))),
            "structurally-broken quorum must keep an Invalid status, got {:?}",
            statuses.get(&broken_hash),
        );
        for hash in [unknown_hash, second_unknown_hash] {
            assert!(
                matches!(statuses.get(&hash), Some(LLMQEntryVerificationStatus::Skipped(_))),
                "each unresolvable quorum must surface as Skipped on its own, got {:?} for {:?}",
                statuses.get(&hash),
                hash,
            );
        }
    }
}
