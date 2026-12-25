use crate::sml_engine::{
    cycle_quarter_work_heights, rotated_cycle_base_height, MasternodeListEngine, WORK_DIFF_DEPTH,
};
use crate::storage::BlockHeaderStorage;
use dashcore::hash_types::QuorumModifierHash;
use dashcore::network::message_qrinfo::{MNSkipListMode, QuorumSnapshot};
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::llmq_type::rotation::LLMQQuarterReconstructionType;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::masternode_list_entry::qualified_masternode_list_entry::QualifiedMasternodeListEntry;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::sml::quorum_entry::quorum_modifier_type::LLMQModifierType;
use dashcore::sml::quorum_validation_error::QuorumValidationError;
use dashcore::{BlockHash, Network};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

impl<H: BlockHeaderStorage> MasternodeListEngine<H> {
    /// The members of each rotated quorum, in order, each with its own result
    /// so one that cannot be resolved does not fail the others. The older
    /// quarters come from the QRInfo's `snapshots` by work block hash.
    pub(super) async fn find_rotated_masternodes_for_quorums<'a>(
        &'a self,
        quorums: &[&'a QualifiedQuorumEntry],
        snapshots: &BTreeMap<BlockHash, QuorumSnapshot>,
    ) -> Vec<Result<Vec<&'a QualifiedMasternodeListEntry>, QuorumValidationError>> {
        // Quorums of a cycle share its reconstruction.
        let mut cycles: BTreeMap<CoreBlockHeight, Vec<Vec<&QualifiedMasternodeListEntry>>> =
            BTreeMap::new();
        let mut members = Vec::with_capacity(quorums.len());
        for quorum in quorums {
            let quorum_hash = quorum.quorum_entry.quorum_hash;
            let invalid_index = |index| QuorumValidationError::InvalidQuorumIndex {
                quorum_hash,
                index,
            };
            let Some(height) = self.height_if_known(&quorum_hash).await else {
                members.push(Err(QuorumValidationError::RequiredBlockNotPresent(
                    quorum_hash,
                    "rotated quorum height".to_string(),
                )));
                continue;
            };
            let Some(quorum_index) = quorum.quorum_entry.quorum_index else {
                members
                    .push(Err(QuorumValidationError::RequiredQuorumIndexNotPresent(quorum_hash)));
                continue;
            };
            let Some(cycle_base) = rotated_cycle_base_height(&quorum.quorum_entry, height) else {
                members.push(Err(invalid_index(quorum_index)));
                continue;
            };
            let members_by_index = match cycles.entry(cycle_base) {
                Entry::Occupied(cached) => cached.into_mut(),
                Entry::Vacant(slot) => {
                    let legacy = if let Some(expected) = self
                        .network
                        .legacy_rotation_cycle_hash(cycle_base)
                        .and_then(|hash| hash.parse::<BlockHash>().ok())
                    {
                        let hash = self.hash_at(cycle_base).await.unwrap_or_else(|e| {
                            tracing::warn!(
                                "Could not look up the rotation cycle base at height {cycle_base}: {e}"
                            );
                            None
                        });
                        let Some(hash) = hash else {
                            members.push(Err(QuorumValidationError::RequiredBlockNotPresent(
                                expected,
                                format!("rotation cycle base at height {cycle_base}"),
                            )));
                            continue;
                        };
                        hash == expected
                    } else {
                        false
                    };
                    match self.rotated_cycle_members(
                        quorum.quorum_entry.llmq_type,
                        cycle_base,
                        legacy,
                        snapshots,
                    ) {
                        Ok(members_by_index) => slot.insert(members_by_index),
                        Err(e) => {
                            members.push(Err(e));
                            continue;
                        }
                    }
                }
            };
            members.push(
                members_by_index
                    .get(quorum_index as usize)
                    .cloned()
                    .ok_or(invalid_index(quorum_index)),
            );
        }
        members
    }

    /// The members of every quorum of the cycle based at `cycle_base`, by
    /// quorum index: three quarters rebuilt from snapshots, the newest from
    /// the masternodes they left unused.
    fn rotated_cycle_members(
        &self,
        llmq_type: LLMQType,
        cycle_base: CoreBlockHeight,
        legacy: bool,
        snapshots: &BTreeMap<BlockHash, QuorumSnapshot>,
    ) -> Result<Vec<Vec<&QualifiedMasternodeListEntry>>, QuorumValidationError> {
        let [h_3c, h_2c, h_c, h] = cycle_quarter_work_heights(cycle_base, llmq_type)
            .map(|height| height.ok_or(QuorumValidationError::CycleBaseHeightTooLow(cycle_base)));
        let snapshot_quarter = |height| {
            self.quarter_members(
                llmq_type,
                LLMQQuarterReconstructionType::Snapshot,
                height,
                false,
                snapshots,
            )
        };
        let q_3c = snapshot_quarter(h_3c?)?;
        let q_2c = snapshot_quarter(h_2c?)?;
        let q_c = snapshot_quarter(h_c?)?;
        let q_h = self.quarter_members(
            llmq_type,
            LLMQQuarterReconstructionType::New {
                previous_quarters: [&q_c, &q_2c, &q_3c],
            },
            h?,
            legacy,
            snapshots,
        )?;

        let quorum_count = llmq_type.active_quorum_count() as usize;
        let mut members: Vec<Vec<&QualifiedMasternodeListEntry>> = vec![Vec::new(); quorum_count];
        for (index, quorum_members) in members.iter_mut().enumerate() {
            for quarter in [&q_3c, &q_2c, &q_c, &q_h] {
                quorum_members.extend(quarter.get(index).into_iter().flatten());
            }
        }
        Ok(members)
    }

    /// Returns one quarter's members by quorum index, from the list at `work_block_height` under
    /// the modifier built from that work block's coinbase ChainLock, as Dash Core's
    /// `GetHashModifierFromWorkBlock` does.
    fn quarter_members<'a: 'b, 'b>(
        &'a self,
        llmq_type: LLMQType,
        reconstruction_type: LLMQQuarterReconstructionType<'a, 'b>,
        work_block_height: CoreBlockHeight,
        legacy: bool,
        snapshots: &BTreeMap<BlockHash, QuorumSnapshot>,
    ) -> Result<Vec<Vec<&'a QualifiedMasternodeListEntry>>, QuorumValidationError> {
        let masternode_list = self
            .masternode_lists
            .get(&work_block_height)
            .ok_or(QuorumValidationError::RequiredMasternodeListNotPresent(work_block_height))?;
        let work_block_hash = masternode_list.block_hash;
        let chain_lock = self.work_block_chain_lock(work_block_height, &work_block_hash).ok_or(
            QuorumValidationError::RequiredChainLockNotPresent(work_block_height, work_block_hash),
        )?;
        let quorum_count = llmq_type.active_quorum_count() as usize;
        let quarter_size = llmq_type.size() as usize / 4;
        let quorum_modifier_type = LLMQModifierType::new_quorum_modifier_type(
            llmq_type,
            work_block_hash,
            work_block_height,
            chain_lock,
            self.network,
        )?;
        match reconstruction_type {
            LLMQQuarterReconstructionType::Snapshot => {
                let snapshot = snapshots
                    .get(&work_block_hash)
                    .ok_or(QuorumValidationError::RequiredSnapshotNotPresent(work_block_hash))?;
                let (used, unused) = masternode_list.used_and_unused_masternodes_for_quorum(
                    llmq_type,
                    quorum_modifier_type,
                    snapshot,
                    self.network,
                );
                // Both partitions are already in descending score order.
                let candidates: Vec<_> = unused.into_iter().chain(used).collect();
                replay_snapshot(snapshot, &candidates, quorum_count, quarter_size)
            }
            LLMQQuarterReconstructionType::New {
                previous_quarters,
            } => {
                let base = work_block_height + WORK_DIFF_DEPTH;
                let include_removed = self.network != Network::Testnet
                    && self.network.chain_params().is_some_and(|params| {
                        base.saturating_add(1) < params.consensus.v19_height.to_u32()
                    });
                Ok(new_quarters(
                    masternode_list,
                    previous_quarters,
                    quorum_modifier_type.build_llmq_hash(),
                    quorum_count,
                    quarter_size,
                    include_removed,
                    legacy,
                ))
            }
        }
    }
}

type Member<'a> = &'a QualifiedMasternodeListEntry;

fn replay_snapshot<'a>(
    snapshot: &QuorumSnapshot,
    candidates: &[Member<'a>],
    slots: usize,
    size: usize,
) -> Result<Vec<Vec<Member<'a>>>, QuorumValidationError> {
    if snapshot.active_quorum_members.len() < candidates.len() {
        return Err(QuorumValidationError::InvalidQuorumSnapshot);
    }
    let skips = &snapshot.skip_list;
    Ok(match snapshot.skip_list_mode {
        MNSkipListMode::ShortQuarters => {
            let mut steps = Vec::with_capacity(skips.len());
            let mut step: usize = 0;
            for &delta in skips {
                if delta < 0 || (delta == 0 && !steps.is_empty()) {
                    return Err(QuorumValidationError::InvalidQuorumSnapshot);
                }
                step = step
                    .checked_add(delta as usize)
                    .ok_or(QuorumValidationError::InvalidQuorumSnapshot)?;
                steps.push(step);
            }
            let mut steps = steps.into_iter().peekable();
            let quarters = walk_quarters(candidates, slots, size, |_, step, _, _| {
                steps.next_if_eq(&step).is_none()
            });
            if steps.next().is_some()
                || quarters.iter().any(|q| q.iter().enumerate().any(|(i, mn)| q[..i].contains(mn)))
            {
                return Err(QuorumValidationError::InvalidQuorumSnapshot);
            }
            quarters
        }
        _ if candidates.is_empty() => vec![vec![]; slots],
        MNSkipListMode::NoSkipping => {
            let mut combined = candidates.iter().cycle();
            (0..slots).map(|_| (&mut combined).take(size).copied().collect()).collect()
        }
        MNSkipListMode::SkipFirst => {
            let mut first = 0;
            let mut positions = skips
                .iter()
                .map(|&s| {
                    if first == 0 {
                        first = s;
                        s
                    } else {
                        first.wrapping_add(s)
                    }
                })
                .peekable();
            let mut pos = 0;
            (0..slots)
                .map(|_| {
                    let mut quarter = Vec::with_capacity(size);
                    while quarter.len() < size {
                        if positions.next_if_eq(&(pos as i32)).is_none() {
                            quarter.push(candidates[pos]);
                        }
                        pos = (pos + 1) % candidates.len();
                    }
                    quarter
                })
                .collect()
        }
        MNSkipListMode::SkipExcept => vec![
            skips
                .iter()
                .filter_map(|&i| candidates.get(i as usize))
                .take(size)
                .copied()
                .collect();
            slots
        ],
        MNSkipListMode::SkipAll => vec![vec![]; slots],
    })
}

/// A full pass without an addition ends only the current slot. The next slot
/// continues at the next step, even when the previous quarter stayed empty.
fn walk_quarters<'a>(
    candidates: &[Member<'a>],
    slots: usize,
    size: usize,
    mut can_add: impl FnMut(usize, usize, Member<'a>, &[Member<'a>]) -> bool,
) -> Vec<Vec<Member<'a>>> {
    let mut quarters = vec![vec![]; slots];
    let mut step = 0;
    for (slot, quarter) in quarters.iter_mut().enumerate() {
        let mut skipped = 0;
        while quarter.len() < size && skipped < candidates.len() {
            let member = candidates[step % candidates.len()];
            if can_add(slot, step, member, quarter) {
                quarter.push(member);
                skipped = 0;
            } else {
                skipped += 1;
            }
            step += 1;
        }
    }
    quarters
}

fn new_quarters<'a>(
    list: &'a MasternodeList,
    previous_quarters: [&Vec<Vec<Member<'a>>>; 3],
    modifier: QuorumModifierHash,
    slots: usize,
    size: usize,
    include_removed: bool,
    legacy: bool,
) -> Vec<Vec<Member<'a>>> {
    let too_few_enabled = || {
        list.masternodes.values().filter(|mn| mn.masternode_list_entry.is_valid).take(size).count()
            < size
    };
    if legacy && too_few_enabled() {
        return vec![vec![]; slots];
    }
    let (used, unused, previous) =
        list.usage_info_with_removed(previous_quarters, slots, include_removed);
    let sorted = |nodes| {
        MasternodeList::scores_for_quorum_for_masternodes(nodes, modifier, false)
            .into_values()
            .rev()
    };
    let mut candidates: Vec<_> = sorted(unused).chain(sorted(used)).collect();
    let quarters = select_quarters(&candidates, &previous, size, legacy);

    // A short snapshot can name only members still present in the work block.
    if include_removed && (quarters.iter().any(|q| q.len() < size) || too_few_enabled()) {
        let count = candidates.len();
        candidates.retain(|mn| {
            list.masternodes.contains_key(&mn.masternode_list_entry.pro_reg_tx_hash.reverse())
        });
        if candidates.len() != count {
            return select_quarters(&candidates, &previous, size, false);
        }
    }
    quarters
}

fn select_quarters<'a>(
    candidates: &[Member<'a>],
    previous: &[Vec<Member<'a>>],
    size: usize,
    legacy: bool,
) -> Vec<Vec<Member<'a>>> {
    let can_add = |slot: usize, _: usize, mn: Member, quarter: &[Member]| {
        !previous[slot].iter().chain(quarter).any(|used| {
            used.masternode_list_entry.pro_reg_tx_hash == mn.masternode_list_entry.pro_reg_tx_hash
        })
    };
    if !legacy {
        return walk_quarters(candidates, previous.len(), size, can_add);
    }
    let mut quarters = vec![vec![]; previous.len()];
    let mut pos = 0;
    for (slot, quarter) in quarters.iter_mut().enumerate() {
        let start = pos;
        let mut updated = false;
        while quarter.len() < size && previous[slot].len() + quarter.len() < candidates.len() {
            let mn = candidates[pos];
            if can_add(slot, pos, mn, quarter) {
                quarter.push(mn);
                updated = true;
            }
            pos = (pos + 1) % candidates.len();
            if pos == start {
                if !updated {
                    return vec![vec![]; previous.len()];
                }
                updated = false;
            }
        }
    }
    quarters
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use super::*;
    use crate::sml_engine::test_support::{quorum_entry, TestEngine};
    use crate::validation::{InstantLockValidationError, InstantLockValidator, Validator};
    use dashcore::bls_sig_utils::{BLSPublicKey, BlsScheme};
    use dashcore::consensus::deserialize;
    use dashcore::hash_types::ConfirmedHash;
    use dashcore::network::message_qrinfo::QRInfo;
    use dashcore::network::message_sml::MnListDiff;
    use dashcore::sml::masternode_list_entry::{
        EntryMasternodeType, MasternodeListEntry, MasternodeNetInfo,
    };
    use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
    use dashcore::{InstantLock, ProTxHash, PubkeyHash, QuorumHash};

    fn entry(byte: u8) -> QualifiedMasternodeListEntry {
        MasternodeListEntry {
            version: 2,
            pro_reg_tx_hash: ProTxHash::from_byte_array([byte; 32]),
            confirmed_hash: Some(ConfirmedHash::from_byte_array([byte; 32])),
            service_address: MasternodeNetInfo::Legacy(SocketAddr::from(([127, 0, 0, 1], 9999))),
            operator_public_key: BLSPublicKey::from([byte; 48]),
            key_id_voting: PubkeyHash::from_byte_array([byte; 20]),
            is_valid: true,
            mn_type: EntryMasternodeType::Regular,
        }
        .into()
    }

    /// Entries in the score order snapshot replay sees them:
    /// descending scores under the given modifier, matching the combined
    /// unused-then-used list for an all-unused input.
    fn score_sorted(
        entries: &[QualifiedMasternodeListEntry],
        modifier: QuorumModifierHash,
    ) -> Vec<&QualifiedMasternodeListEntry> {
        MasternodeList::scores_for_quorum_for_masternodes(entries.iter(), modifier, false)
            .into_values()
            .rev()
            .collect()
    }

    fn snapshot(mode: MNSkipListMode, skip_list: Vec<i32>) -> QuorumSnapshot {
        QuorumSnapshot {
            skip_list_mode: mode,
            active_quorum_members: vec![],
            skip_list,
        }
    }

    fn pro_reg_tx_hashes(quarter: &[&QualifiedMasternodeListEntry]) -> Vec<ProTxHash> {
        quarter.iter().map(|entry| entry.masternode_list_entry.pro_reg_tx_hash).collect()
    }

    fn rotated_quorum(quorum_hash: QuorumHash, quorum_index: i16) -> QualifiedQuorumEntry {
        quorum_entry(LLMQType::Llmqtype60_75, quorum_hash, Some(quorum_index)).into()
    }

    async fn apply_work_list(
        engine: &mut TestEngine,
        height: CoreBlockHeight,
        members: impl IntoIterator<Item = u8>,
    ) -> BlockHash {
        let block_hash = BlockHash::dummy(height);
        engine.feed_block_height(height, block_hash);
        engine
            .apply_diff(MnListDiff {
                block_hash,
                new_masternodes: members
                    .into_iter()
                    .map(|byte| entry(byte).masternode_list_entry)
                    .collect(),
                ..MnListDiff::dummy(0, 1)
            })
            .await
            .unwrap();
        block_hash
    }

    #[tokio::test]
    async fn listed_testnet_cycle_uses_legacy_walk_only_for_its_base_hash() {
        let cycle_base = 838_368;
        let listed_hash: BlockHash =
            "000000c2b743330194753dd04612d315c6d6fa82bb2dd8133390d322665652a8".parse().unwrap();
        let quorum = rotated_quorum(BlockHash::dummy(cycle_base + 1), 1);
        let heights = cycle_quarter_work_heights(cycle_base, quorum.quorum_entry.llmq_type)
            .map(Option::unwrap);
        let mut engine = TestEngine::empty(Network::Testnet);
        engine.feed_block_height(cycle_base + 1, quorum.quorum_entry.quorum_hash);
        let mut snapshots = BTreeMap::new();
        for height in heights {
            let work_hash = apply_work_list(&mut engine, height, [1]).await;
            if height != heights[3] {
                snapshots.insert(
                    work_hash,
                    QuorumSnapshot {
                        active_quorum_members: vec![false],
                        ..snapshot(MNSkipListMode::SkipAll, vec![])
                    },
                );
            }
        }

        // One enabled member is enough for a short quarter, but the legacy walk returns early.
        for (base_hash, expected) in [
            (listed_hash, vec![]),
            (BlockHash::dummy(cycle_base), vec![entry(1).masternode_list_entry.pro_reg_tx_hash]),
        ] {
            engine.feed_block_height(cycle_base, base_hash);
            let members = engine
                .find_rotated_masternodes_for_quorums(&[&quorum], &snapshots)
                .await
                .remove(0)
                .unwrap();
            assert_eq!(pro_reg_tx_hashes(&members), expected, "cycle base {base_hash}");
            engine.forget_block(&base_hash);
        }
        let result =
            engine.find_rotated_masternodes_for_quorums(&[&quorum], &snapshots).await.remove(0);
        assert!(
            matches!(
                result,
                Err(QuorumValidationError::RequiredBlockNotPresent(hash, _)) if hash == listed_hash
            ),
            "expected the missing cycle base, got {result:?}"
        );
    }

    #[tokio::test]
    async fn removed_masternodes_follow_the_v19_and_testnet_rules() {
        let llmq_type = LLMQType::Llmqtype60_75;
        let slots = llmq_type.active_quorum_count() as usize;
        let mainnet = Network::Mainnet;
        let testnet = Network::Testnet;
        let v19 = mainnet.chain_params().unwrap().consensus.v19_height.to_u32();
        let removed = entry(16).masternode_list_entry.pro_reg_tx_hash;

        for (network, cycle_base, retains_removed) in [
            (mainnet, v19 - llmq_type.dkg_interval(), true),
            (mainnet, v19, false),
            (testnet, 838_080, false),
            (mainnet, v19 - 2, true),
            (mainnet, v19 - 1, false),
        ] {
            let [oldest, second, recent, newest] =
                cycle_quarter_work_heights(cycle_base, llmq_type).map(Option::unwrap);
            let mut engine = TestEngine::empty(network);
            let mut snapshots = BTreeMap::new();
            // Each nonempty snapshot assigns its only member to one slot. Slot 1
            // needs the removed member to fill its newest quarter.
            let slot_one = [0, 2].into_iter().chain(vec![1; slots - 2]).collect();
            for (height, member, mode, skips) in [
                (oldest, 1, MNSkipListMode::SkipAll, vec![]),
                (second, 16, MNSkipListMode::ShortQuarters, vec![1; slots]),
                (recent, 1, MNSkipListMode::ShortQuarters, slot_one),
            ] {
                let hash = apply_work_list(&mut engine, height, [member]).await;
                snapshots.insert(
                    hash,
                    QuorumSnapshot {
                        active_quorum_members: vec![false],
                        ..snapshot(mode, skips)
                    },
                );
            }
            apply_work_list(&mut engine, newest, 1..=15).await;

            let quorum_hash = BlockHash::dummy(cycle_base + 1);
            let quorum = rotated_quorum(quorum_hash, 1);
            let members = if ![v19 - 2, v19 - 1].contains(&cycle_base) {
                engine.feed_block_height(cycle_base + 1, quorum_hash);
                engine
                    .find_rotated_masternodes_for_quorums(&[&quorum], &snapshots)
                    .await
                    .remove(0)
                    .unwrap()
            } else {
                // No real cycle starts one or two blocks before mainnet v19.
                engine
                    .rotated_cycle_members(llmq_type, cycle_base, false, &snapshots)
                    .unwrap()
                    .remove(1)
            };
            assert_eq!(
                members.len(),
                15 + usize::from(retains_removed),
                "{network} cycle {cycle_base}"
            );
            assert_eq!(
                pro_reg_tx_hashes(&members).contains(&removed),
                retains_removed,
                "{network} cycle {cycle_base}"
            );
        }
    }

    #[tokio::test]
    async fn unusable_quorum_index_is_rejected_instead_of_underflowing_the_cycle_base() {
        let mut engine = TestEngine::empty(Network::Mainnet);
        let negative_index_hash = QuorumHash::from_byte_array([1; 32]);
        let index_above_height_hash = QuorumHash::from_byte_array([2; 32]);
        engine.feed_block_height(1000, negative_index_hash);
        engine.feed_block_height(3, index_above_height_hash);

        let quorums =
            [rotated_quorum(negative_index_hash, -1), rotated_quorum(index_above_height_hash, 5)];
        let borrowed: Vec<&QualifiedQuorumEntry> = quorums.iter().collect();
        let results =
            engine.find_rotated_masternodes_for_quorums(&borrowed, &BTreeMap::new()).await;
        assert_eq!(results.len(), 2);
        for result in &results {
            assert!(
                matches!(result, Err(QuorumValidationError::InvalidQuorumIndex { .. })),
                "expected an invalid index error, got {result:?}"
            );
        }
    }

    /// A rotated cycle needs the coinbase ChainLock of every quarter's work block, and none from
    /// its quorum entries. A quarter whose coinbase was not read skips the cycle.
    #[tokio::test]
    async fn quarters_read_the_coinbase_chain_locks_of_their_work_blocks() {
        let llmq_type = LLMQType::Llmqtype60_75;
        let cycle_base = llmq_type.dkg_interval() * 100;
        let [Some(h_3c), Some(h_2c), Some(h_c), Some(h)] =
            cycle_quarter_work_heights(cycle_base, llmq_type)
        else {
            panic!("the cycle is above genesis");
        };
        let mut engine = TestEngine::dummy_with_lists(&[h_3c, h_2c, h_c, h]);
        for height in [h_3c, h_c, h] {
            engine.coinbase_chain_locks.insert(height, (BlockHash::dummy(height), None));
        }
        let snapshots: BTreeMap<BlockHash, QuorumSnapshot> = [h_3c, h_2c, h_c]
            .into_iter()
            .map(|height| (BlockHash::dummy(height), snapshot(MNSkipListMode::SkipAll, vec![])))
            .collect();
        let quorums = [0, 1].map(|index: u8| {
            let quorum_hash = QuorumHash::from_byte_array([index + 1; 32]);
            engine.feed_block_height(cycle_base + u32::from(index), quorum_hash);
            rotated_quorum(quorum_hash, i16::from(index))
        });
        assert!(quorums.iter().all(|quorum| quorum.verifying_chain_lock_signature.is_none()));
        let borrowed: Vec<&QualifiedQuorumEntry> = quorums.iter().collect();

        let results = engine.find_rotated_masternodes_for_quorums(&borrowed, &snapshots).await;
        for result in &results {
            assert!(
                matches!(
                    result,
                    Err(QuorumValidationError::RequiredChainLockNotPresent(height, block_hash))
                        if *height == h_2c && *block_hash == BlockHash::dummy(h_2c)
                ),
                "a quarter without its coinbase ChainLock must skip its cycle, got {result:?}"
            );
        }

        engine.coinbase_chain_locks.insert(h_2c, (BlockHash::dummy(h_2c), None));
        let results = engine.find_rotated_masternodes_for_quorums(&borrowed, &snapshots).await;
        assert!(
            results.iter().all(Result::is_ok),
            "with every quarter's coinbase ChainLock recorded the cycle resolves, got {results:?}"
        );
    }

    // Core regtest with 4:1 rotation. Four consecutive cycles with one evonode
    // cover every position of the nonempty quarter. A second evonode joins for the last case.
    #[tokio::test]
    async fn regtest_qrinfo_reconstructs_the_signers_of_both_slots() {
        for (bytes, base) in [
            (include_bytes!("../../../dash/tests/data/qrinfo_regtest/644.bin").as_slice(), 624),
            (include_bytes!("../../../dash/tests/data/qrinfo_regtest/668.bin"), 648),
            (include_bytes!("../../../dash/tests/data/qrinfo_regtest/692.bin"), 672),
            (include_bytes!("../../../dash/tests/data/qrinfo_regtest/716.bin"), 696),
            (include_bytes!("../../../dash/tests/data/qrinfo_regtest/836.bin"), 816),
        ] {
            let info: QRInfo = deserialize(bytes).unwrap();
            let mut engine = TestEngine::empty(Network::Regtest);
            let mut snapshots = BTreeMap::new();
            let (oldest, diff) = info.quorum_snapshot_and_mn_list_diff_at_h_minus_4c.unwrap();
            for (diff, snapshot) in [
                (diff, Some(oldest)),
                (info.mn_list_diff_at_h_minus_3c, Some(info.quorum_snapshot_at_h_minus_3c)),
                (info.mn_list_diff_at_h_minus_2c, Some(info.quorum_snapshot_at_h_minus_2c)),
                (info.mn_list_diff_at_h_minus_c, Some(info.quorum_snapshot_at_h_minus_c)),
                (info.mn_list_diff_h, None),
            ] {
                if let Some(snapshot) = snapshot {
                    snapshots.insert(diff.block_hash, snapshot);
                }
                let height = CoinbasePayload::from_coinbase_tx(&diff.coinbase_tx).unwrap().height;
                engine.feed_block_height(height, diff.block_hash);
                engine.apply_diff(diff).await.unwrap();
            }
            let mut cycle = BTreeMap::new();
            for q in info.last_commitment_per_index {
                let index = q.quorum_index.unwrap() as u16;
                engine.feed_block_height(base + u32::from(index), q.quorum_hash);
                cycle.insert(index, QualifiedQuorumEntry::from(q));
            }
            assert_eq!(cycle.len(), 2);
            let quorums: Vec<_> = cycle.values().collect();
            let members = engine.find_rotated_masternodes_for_quorums(&quorums, &snapshots).await;
            for (quorum, members) in quorums.into_iter().zip(members) {
                let members = members.unwrap();
                assert_eq!(
                    members.len(),
                    if base == 816 {
                        2
                    } else {
                        1
                    }
                );
                quorum.validate([&members[0].masternode_list_entry], BlsScheme::Modern).unwrap();
            }
            if base == 696 {
                for (slot, bytes) in [
                    include_bytes!("../../../dash/tests/data/qrinfo_regtest/lock0.bin"),
                    include_bytes!("../../../dash/tests/data/qrinfo_regtest/lock1.bin"),
                ]
                .iter()
                .enumerate()
                {
                    let lock: InstantLock = deserialize(bytes.as_slice()).unwrap();
                    InstantLockValidator::new(&cycle).validate(&lock).unwrap();
                    let wrong = BTreeMap::from([(slot as u16, cycle[&(1 - slot as u16)].clone())]);
                    assert!(matches!(
                        InstantLockValidator::new(&wrong).validate(&lock),
                        Err(InstantLockValidationError::InvalidSignature(_))
                    ));
                }
            }
        }
    }

    #[test]
    fn short_quarters_follow_skip_steps_across_slots() {
        let entries = [entry(1), entry(2), entry(3)];
        let candidates: Vec<_> = entries.iter().collect();
        let replay = |count, size, skips| {
            let mut snap = snapshot(MNSkipListMode::ShortQuarters, skips);
            snap.active_quorum_members = vec![false; count];
            replay_snapshot(&snap, &candidates[..count], 2, size)
        };
        for quarters in [replay(1, 1, vec![0, 1]), replay(0, 1, vec![])] {
            let quarters = quarters.unwrap();
            assert_eq!(quarters.len(), 2);
            assert!(quarters.iter().all(Vec::is_empty));
        }
        assert_eq!(
            replay(3, 2, vec![0, 2, 2]).unwrap(),
            vec![vec![candidates[1], candidates[0]], vec![candidates[2], candidates[0]]]
        );
        for (count, size, skips) in
            [(1, 1, vec![-1]), (1, 1, vec![0, 0]), (1, 1, vec![2]), (1, 2, vec![]), (0, 1, vec![0])]
        {
            assert!(replay(count, size, skips).is_err());
        }
        for mode in 0..=4 {
            let snap = snapshot(MNSkipListMode::from(mode), vec![]);
            assert!(replay_snapshot(&snap, &candidates, 2, 1).is_err());
        }
    }

    #[test]
    fn newest_quarter_keeps_partial_slots_and_continues_after_a_full_pass() {
        let (a, b, c) = (entry(1), entry(2), entry(3));
        let candidates = [&a, &b, &c];
        let previous = [vec![&a, &c], vec![]];
        assert_eq!(select_quarters(&candidates, &previous, 2, false), vec![vec![&b], vec![&c, &a]]);
        assert_eq!(select_quarters(&candidates, &previous, 2, true), vec![vec![&b], vec![&c, &a]]);
        assert_eq!(select_quarters(&[&a], &[vec![], vec![&a]], 2, false), vec![vec![&a], vec![]]);
    }

    #[test]
    fn removed_members_survive_only_full_pre_v19_walks() {
        let (a, b) = (entry(1), entry(2));
        let list = MasternodeList::build(
            BTreeMap::from([(
                a.masternode_list_entry.pro_reg_tx_hash.reverse(),
                Arc::new(a.clone()),
            )]),
            BTreeMap::new(),
            BlockHash::all_zeros(),
            100,
        )
        .build();
        let previous = vec![vec![&a], vec![&b]];
        let empty = vec![];
        let select = |list, size, removed, legacy| {
            new_quarters(
                list,
                [&previous, &empty, &empty],
                QuorumModifierHash::all_zeros(),
                2,
                size,
                removed,
                legacy,
            )
        };
        assert_eq!(select(&list, 1, true, false), vec![vec![&b], vec![&a]]);
        assert_eq!(select(&list, 1, false, false), vec![vec![], vec![&a]]);
        assert_eq!(select(&list, 2, true, false), vec![vec![], vec![&a]]);
        assert!(select(&list, 2, false, true).iter().all(Vec::is_empty));
        let no_enabled = MasternodeList::empty(BlockHash::all_zeros(), 100);
        assert!(select(&no_enabled, 1, true, false).iter().all(Vec::is_empty));
    }

    #[test]
    fn no_skipping_fills_quarters_with_circular_wrap_around() {
        let entries: Vec<QualifiedMasternodeListEntry> = (1..=6).map(entry).collect();
        let modifier = QuorumModifierHash::from_byte_array([9; 32]);
        let sorted = score_sorted(&entries, modifier);

        let mut snap = snapshot(MNSkipListMode::NoSkipping, vec![]);
        snap.active_quorum_members = vec![false; entries.len()];
        let quarters = replay_snapshot(&snap, &sorted, 3, 4).unwrap();

        assert_eq!(quarters.len(), 3);
        let expected: Vec<Vec<ProTxHash>> = vec![
            pro_reg_tx_hashes(&[sorted[0], sorted[1], sorted[2], sorted[3]]),
            pro_reg_tx_hashes(&[sorted[4], sorted[5], sorted[0], sorted[1]]),
            pro_reg_tx_hashes(&[sorted[2], sorted[3], sorted[4], sorted[5]]),
        ];
        let actual: Vec<Vec<ProTxHash>> =
            quarters.iter().map(|quarter| pro_reg_tx_hashes(quarter)).collect();
        assert_eq!(actual, expected, "one shared cursor must wrap around the combined list");
    }

    #[test]
    fn empty_masternode_list_yields_empty_quarters_for_every_mode() {
        for mode in (0..=4).map(MNSkipListMode::from) {
            let quarters = replay_snapshot(&snapshot(mode, vec![]), &[], 4, 2).unwrap();
            assert_eq!(quarters.len(), 4);
            assert!(
                quarters.iter().all(Vec::is_empty),
                "empty input must yield empty quarters in mode {:?}",
                mode
            );
        }
    }

    #[test]
    fn skip_first_decodes_relative_skip_list_entries() {
        let entries: Vec<QualifiedMasternodeListEntry> = (1..=8).map(entry).collect();
        let modifier = QuorumModifierHash::from_byte_array([9; 32]);
        let sorted = score_sorted(&entries, modifier);

        // The first skip entry is an absolute index. Every later entry is an
        // offset from that first skipped index, not from the preceding one, so
        // [3, 2, 3] skips absolute indexes 3, 5 and 6, which leaves the second
        // quarter one short and wraps it back to the front for its last member.
        // Reading the offsets cumulatively instead would skip 3, 5 and 8,
        // keeping index 6 and never reaching the wrap.
        let mut snap = snapshot(MNSkipListMode::SkipFirst, vec![3, 2, 3]);
        snap.active_quorum_members = vec![false; entries.len()];
        let quarters = replay_snapshot(&snap, &sorted, 2, 3).unwrap();

        let expected: Vec<Vec<ProTxHash>> = vec![
            pro_reg_tx_hashes(&[sorted[0], sorted[1], sorted[2]]),
            pro_reg_tx_hashes(&[sorted[4], sorted[7], sorted[0]]),
        ];
        let actual: Vec<Vec<ProTxHash>> =
            quarters.iter().map(|quarter| pro_reg_tx_hashes(quarter)).collect();
        assert_eq!(actual, expected, "skipped indexes must be excluded from quarter fill");
    }
}
