use std::collections::{BTreeMap, BTreeSet};

use crate::sml_engine::MasternodeListEngine;
use crate::storage::BlockHeaderStorage;
use dashcore::bls_sig_utils::BlsScheme;
use dashcore::network::message_qrinfo::QuorumSnapshot;
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::QUORUM_MEMBER_LIST_OFFSET;
use dashcore::sml::masternode_list_entry::qualified_masternode_list_entry::QualifiedMasternodeListEntry;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::sml::quorum_entry::quorum_modifier_type::LLMQModifierType;
use dashcore::sml::quorum_validation_error::QuorumValidationError;
use dashcore::{BlockHash, QuorumHash};

impl<H: BlockHeaderStorage> MasternodeListEngine<H> {
    /// Validates a non-rotating quorum against the members the list at its
    /// work block selects (DIP-6), under that block's coinbase ChainLock as
    /// Dash Core reads it (`GetHashModifierFromWorkBlock`,
    /// `src/llmq/utils.cpp:87-97`), not the `quorumsCLSigs` value of a diff.
    pub(super) async fn validate_quorum(
        &self,
        quorum: &QualifiedQuorumEntry,
    ) -> Result<(), QuorumValidationError> {
        quorum.quorum_entry.validate_structure(self.network)?;
        let quorum_hash = quorum.quorum_entry.quorum_hash;
        let height = self.height_if_known(&quorum_hash).await.ok_or_else(|| {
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
    ) -> BTreeMap<QuorumHash, LLMQEntryVerificationStatus> {
        let members = self.find_rotated_masternodes_for_quorums(quorums, snapshots).await;
        quorums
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
            .collect()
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
        return Err(QuorumValidationError::InsufficientValidMembers {
            required: count(&entry.valid_members),
            found: count(&entry.valid_members[..members.len()]),
        });
    }

    // Each `signers` bit must resolve to a distinct member. A bit beyond the last member
    // resolves to none.
    let signers = members
        .iter()
        .zip(&entry.signers)
        .filter_map(|(member, signed)| signed.then_some(&member.masternode_list_entry));
    let registrations: BTreeSet<_> = signers.clone().map(|mn| mn.pro_reg_tx_hash).collect();
    let required = count(&entry.signers);
    let found = registrations.len() as u64;
    if found < required {
        return Err(QuorumValidationError::InsufficientSigners {
            required,
            found,
        });
    }
    quorum.validate(signers, BlsScheme::Modern)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::sml_engine::cycle_quarter_work_heights;
    use crate::sml_engine::test_support::{quorum_entry, TestEngine};
    use dashcore::bls_sig_utils::{BLSPublicKey, BLSSignature};
    use dashcore::hash_types::ConfirmedHash;
    use dashcore::network::message_qrinfo::MNSkipListMode;
    use dashcore::network::message_sml::MnListDiff;
    use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
    use dashcore::sml::llmq_type::LLMQType;
    use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
    use dashcore::Network;
    use test_case::test_case;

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

    #[test_case(
        MNSkipListMode::SkipAll, [1, 2, 3, 4], [true; 4], [true, true, true, false],
        QuorumValidationError::InsufficientSigners { required: 4, found: 3 };
        "signer beyond the last member"
    )]
    #[test_case(
        MNSkipListMode::SkipAll, [1, 2, 3, 4], [true, true, true, false], [true; 4],
        QuorumValidationError::InsufficientValidMembers { required: 4, found: 3 };
        "valid member beyond the last member"
    )]
    #[test_case(
        MNSkipListMode::NoSkipping, [1, 1, 1, 4], [true; 4], [true; 4],
        QuorumValidationError::InsufficientSigners { required: 4, found: 2 };
        "repeated signing registration"
    )]
    #[test_case(
        MNSkipListMode::SkipAll, [1, 2, 3, 4], [true, true, true, false], [true, true, true, false],
        QuorumValidationError::AllCommitmentAggregatedSignatureNotValid(
            format!("Invalid BLS signature: {}", "01".repeat(96))
        );
        "clear bits beyond the last member"
    )]
    #[tokio::test]
    async fn commitment_bits_resolve_to_distinct_members(
        oldest_quarter_mode: MNSkipListMode,
        masternode_by_quarter: [u8; 4],
        signers: [bool; 4],
        valid_members: [bool; 4],
        expected: QuorumValidationError,
    ) {
        let mut engine = TestEngine::empty(Network::Regtest);
        let llmq_type = LLMQType::LlmqtypeTestDIP0024;
        let cycle_base = 10 * llmq_type.dkg_interval();
        let quorum_hash = BlockHash::dummy(cycle_base);
        engine.feed_block_height(cycle_base, quorum_hash);

        let heights = cycle_quarter_work_heights(cycle_base, llmq_type).map(Option::unwrap);
        for (height, id) in heights.into_iter().zip(masternode_by_quarter) {
            let mut diff = MnListDiff::dummy(0, id);
            diff.block_hash = BlockHash::dummy(height);
            diff.new_masternodes[0].confirmed_hash = Some(ConfirmedHash::from_byte_array([id; 32]));
            engine.feed_block_height(height, diff.block_hash);
            engine.apply_diff(diff).await.unwrap();
        }
        let modes = [oldest_quarter_mode, MNSkipListMode::NoSkipping, MNSkipListMode::NoSkipping];
        let snapshots = heights
            .into_iter()
            .zip(modes)
            .map(|(height, skip_list_mode)| {
                let snapshot = QuorumSnapshot {
                    skip_list_mode,
                    active_quorum_members: vec![false],
                    skip_list: vec![],
                };
                (BlockHash::dummy(height), snapshot)
            })
            .collect();

        let mut entry = rotating_quorum(quorum_hash, 0, true).quorum_entry;
        entry.signers = signers.to_vec();
        entry.valid_members = valid_members.to_vec();
        let statuses = engine.rotated_quorum_statuses(&[&entry.into()], &snapshots).await;
        assert_eq!(statuses[&quorum_hash], LLMQEntryVerificationStatus::Invalid(expected));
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
            .await;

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
