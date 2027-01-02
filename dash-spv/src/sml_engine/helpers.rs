use crate::sml_engine::{MasternodeListEngine, QuorumStatuses};
use crate::storage::BlockHeaderStorage;
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::network::NetworkLLMQExt;
use dashcore::sml::llmq_type::{LLMQType, QUORUM_MEMBER_LIST_OFFSET};
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::QuorumHash;
use std::collections::BTreeSet;

/// Active windows [`MasternodeListEngine::quorum_entry_at_height`]
/// walks back. Platform selects a signing quorum about 4.5 DKG intervals back,
/// more than one window, and four bound a miss with a wide margin.
const QUORUM_WALK_BACK_ACTIVE_WINDOWS: u32 = 4;

/// Cycles below the tip cycle the oldest diff of an `extraShare` QRInfo
/// reaches (h-4c, DIP-24), so its base must be at least that old.
const QRINFO_BASE_CYCLES_BEHIND: u32 = 4;

impl<H: BlockHeaderStorage> MasternodeListEngine<H> {
    /// The list the next QRInfo at `tip` diffs from: the newest one at or below
    /// its h-4c cycle. `None` sends it without a base.
    pub fn qr_info_base_list(&self, tip: CoreBlockHeight) -> Option<&MasternodeList> {
        let isd_type = self.network.isd_llmq_type();
        let reach = isd_type
            .get_cycle_base_height(tip)
            .checked_sub(QRINFO_BASE_CYCLES_BEHIND * isd_type.dkg_interval())?;
        self.masternode_lists.range(..=reach).next_back().map(|(_, list)| list)
    }

    /// The base height of the oldest cycle whose rotated quorums the engine fetches: the
    /// cycle before its newest list's. `None` before the engine holds a list.
    pub(crate) fn oldest_fetched_cycle_height(&self) -> Option<CoreBlockHeight> {
        let isd_type = self.network.isd_llmq_type();
        self.latest_masternode_list().map(|newest| {
            isd_type
                .get_cycle_base_height(newest.known_height)
                .saturating_sub(isd_type.dkg_interval())
        })
    }

    /// How far below the newest list the engine still reads a list: the QRInfo
    /// base and quarters, the work block of every active quorum, and Platform's
    /// walk-back from up to one active window below the newest list.
    pub(super) fn retention_window(&self) -> CoreBlockHeight {
        let rotation_interval = self.network.isd_llmq_type().dkg_interval();
        let qr_info = (QRINFO_BASE_CYCLES_BEHIND + 1).saturating_mul(rotation_interval);
        let platform = self
            .network
            .platform_type()
            .active_window()
            .saturating_mul(QUORUM_WALK_BACK_ACTIVE_WINDOWS + 1);
        let member_lists = self
            .network
            .enabled_llmq_types()
            .into_iter()
            .filter(|llmq_type| !llmq_type.is_rotating_quorum_type())
            .map(|llmq_type| llmq_type.active_window().saturating_add(QUORUM_MEMBER_LIST_OFFSET))
            .max()
            .unwrap_or_default();
        qr_info.max(platform).max(member_lists)
    }

    /// Once a diff on `base` moved the tip, drops the lists below the retention
    /// window, keeping `base` and the next QRInfo's base, and their cycles.
    pub(super) async fn prune_after_extending(&mut self, base: CoreBlockHeight) {
        let Some(tip) =
            self.latest_masternode_list().map(|list| list.known_height).filter(|tip| *tip > base)
        else {
            return;
        };
        let qr_info_base = self.qr_info_base_list(tip).map_or(tip, |list| list.known_height);
        let floor = tip.saturating_sub(self.retention_window()).min(base).min(qr_info_base);
        let before = self.masternode_lists.len();
        self.masternode_lists.retain(|height, _| *height >= floor);
        let lists = &self.masternode_lists;
        self.coinbase_chain_locks.retain(|height, _| lists.contains_key(height));
        if self.masternode_lists.len() == before {
            return;
        }
        self.retain_listed_statuses();

        let mut below_floor = BTreeSet::new();
        for cycle_hash in self.rotated_quorums_per_cycle.keys() {
            if self.height_if_known(cycle_hash).await.is_some_and(|height| height < floor) {
                below_floor.insert(*cycle_hash);
            }
        }
        self.rotated_quorums_per_cycle.retain(|hash, _| !below_floor.contains(hash));
    }

    /// Drops what the engine built on blocks above `height`, once the header
    /// chain has dropped them for another branch: the lists above it, and the
    /// rotated cycles whose base block left the chain or whose mining window
    /// ends above it, since their commitments may have been mined on the
    /// dropped branch. A cycle whose base block cannot be read goes too:
    /// nothing shows it was mined below `height`.
    pub(crate) async fn truncate_above(&mut self, height: CoreBlockHeight) {
        if let Some(above) = height.checked_add(1) {
            self.masternode_lists.split_off(&above);
            self.coinbase_chain_locks.split_off(&above);
            self.retain_listed_statuses();
        }

        let isd_type = self.network.isd_llmq_type();
        let mut dropped = BTreeSet::new();
        for cycle_hash in self.rotated_quorums_per_cycle.keys() {
            let mined_below = self
                .height_if_known(cycle_hash)
                .await
                .is_some_and(|base| isd_type.dkg_window_at_cycle(base).mining_end <= height);
            if !mined_below {
                dropped.insert(*cycle_hash);
            }
        }
        self.rotated_quorums_per_cycle.retain(|hash, _| !dropped.contains(hash));

        if self.latest_coinbase.as_ref().is_some_and(|coinbase| coinbase.height > height) {
            self.latest_coinbase = None;
        }
    }

    /// Returns the verification status of a quorum.
    pub fn quorum_status(
        &self,
        llmq_type: LLMQType,
        quorum_hash: QuorumHash,
    ) -> LLMQEntryVerificationStatus {
        self.quorum_statuses.get(&(llmq_type, quorum_hash)).cloned().unwrap_or_default()
    }

    /// Returns the verification status of every quorum that has one.
    pub fn quorum_statuses(&self) -> &QuorumStatuses {
        &self.quorum_statuses
    }

    pub(crate) fn set_quorum_status(
        &mut self,
        llmq_type: LLMQType,
        quorum_hash: QuorumHash,
        status: LLMQEntryVerificationStatus,
    ) {
        self.quorum_statuses.insert((llmq_type, quorum_hash), status);
    }

    /// Drops the statuses of quorums no list holds anymore.
    fn retain_listed_statuses(&mut self) {
        let listed: BTreeSet<_> = self
            .masternode_lists
            .values()
            .flat_map(|list| list.quorums.iter())
            .flat_map(|(llmq_type, quorums)| quorums.keys().map(|hash| (*llmq_type, *hash)))
            .collect();
        self.quorum_statuses.retain(|key, _| listed.contains(key));
    }

    /// The quorum as the engine knows it at `height`, with the height of the
    /// list it is read from. The newest list at or below `height` still holding
    /// it answers. A retired quorum is gone from later lists, so the walk goes
    /// back, up to `QUORUM_WALK_BACK_ACTIVE_WINDOWS`. The lists are sparse, so
    /// the next list above answers last, as for ChainLocks. An `Invalid` quorum
    /// is not returned.
    pub fn quorum_entry_at_height(
        &self,
        llmq_type: LLMQType,
        quorum_hash: QuorumHash,
        height: CoreBlockHeight,
    ) -> Option<(CoreBlockHeight, &QualifiedQuorumEntry)> {
        let floor = height.saturating_sub(
            llmq_type.active_window().saturating_mul(QUORUM_WALK_BACK_ACTIVE_WINDOWS),
        );
        if matches!(
            self.quorum_status(llmq_type, quorum_hash),
            LLMQEntryVerificationStatus::Invalid(_)
        ) {
            return None;
        }
        let (_, next_above) = self.masternode_lists_around_height(height);

        self.masternode_lists
            .range(floor..=height)
            .rev()
            .map(|(_, list)| list)
            .chain(next_above)
            .find_map(|list| {
                list.quorum_entry_of_type_for_quorum_hash(llmq_type, quorum_hash)
                    .map(|quorum| (list.known_height, quorum))
            })
    }

    /// Whether the lists can tell a quorum of `llmq_type` usable at `height` is absent.
    /// They must reach as far back as `quorum_entry_at_height` reads, with no two lists further
    /// apart than such a quorum's shortest life, or it can be mined and retired between them unseen.
    pub(crate) fn lists_cover_height(&self, llmq_type: LLMQType, height: CoreBlockHeight) -> bool {
        let floor = height.saturating_sub(
            llmq_type.active_window().saturating_mul(QUORUM_WALK_BACK_ACTIVE_WINDOWS),
        );
        let (Some((&first, _)), Some((&last, _))) = (
            self.masternode_lists.range(..=floor).next_back(),
            self.masternode_lists.range(height..).next(),
        ) else {
            return false;
        };
        // A rotating quorum is replaced in the next cycle, a non-rotating one
        // once each active slot has had a new one. Both can be mined late in
        // their mining window and replaced early in the next.
        let active_life = if llmq_type.is_rotating_quorum_type() {
            llmq_type.dkg_interval()
        } else {
            llmq_type.active_window()
        };
        let mining = llmq_type.dkg_window_at_cycle(0);
        let shortest_life =
            active_life.saturating_sub(mining.mining_end.saturating_sub(mining.mining_start));
        let heights: Vec<CoreBlockHeight> =
            self.masternode_lists.range(first..=last).map(|(height, _)| *height).collect();
        heights.windows(2).all(|pair| pair[1] - pair[0] <= shortest_life)
    }
}

#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;
    use crate::sml_engine::test_support::TestEngine;
    use dashcore::bls_sig_utils::{BLSPublicKey, BLSSignature};
    use dashcore::hash_types::QuorumVVecHash;
    use dashcore::sml::quorum_validation_error::QuorumValidationError;
    use dashcore::transaction::special_transaction::quorum_commitment::QuorumEntry;
    use dashcore::{BlockHash, Network};
    use test_case::test_case;

    pub(super) const PLATFORM_TYPE: LLMQType = LLMQType::LlmqtypeDevnetPlatform;

    pub(super) fn quorum_entry(quorum_hash: QuorumHash, pubkey: u8) -> QualifiedQuorumEntry {
        QuorumEntry {
            version: 2,
            llmq_type: PLATFORM_TYPE,
            quorum_hash,
            quorum_index: Some(0),
            signers: vec![true; 4],
            valid_members: vec![true; 4],
            quorum_public_key: BLSPublicKey::from([pubkey; 48]),
            quorum_vvec_hash: QuorumVVecHash::all_zeros(),
            threshold_sig: BLSSignature::from([1; 96]),
            all_commitment_aggregated_signature: BLSSignature::from([1; 96]),
        }
        .into()
    }

    fn list_with_quorums(height: u32, quorums: &[QualifiedQuorumEntry]) -> MasternodeList {
        let mut list =
            MasternodeList::empty(BlockHash::from_byte_array([height as u8; 32]), height);
        let by_hash = std::sync::Arc::make_mut(&mut list.quorums).entry(PLATFORM_TYPE).or_default();
        for quorum in quorums {
            by_hash.insert(quorum.quorum_entry.quorum_hash, std::sync::Arc::new(quorum.clone()));
        }
        list
    }

    /// A quorum retired out of the active set is dropped from the nearest list at or below the
    /// lookup height, but the backward walk resolves it from the earlier list that still holds it.
    #[test]
    fn resolves_retired_quorum_from_earlier_list() {
        let retired_hash = QuorumHash::from_byte_array([0xAB; 32]);
        let active_hash = QuorumHash::from_byte_array([0xCD; 32]);
        let retired = quorum_entry(retired_hash, 7);

        let mut engine = TestEngine::empty(Network::Mainnet);
        // Pre-retirement list still holds the retired quorum.
        engine.masternode_lists.insert(148, list_with_quorums(148, slice::from_ref(&retired)));
        // Post-retirement list holds only the then-active quorum, not the retired one.
        engine
            .masternode_lists
            .insert(208, list_with_quorums(208, &[quorum_entry(active_hash, 9)]));

        // The nearest list at or below the lookup height no longer holds the retired quorum.
        let nearest = &engine.masternode_lists[&208];
        assert!(nearest
            .quorum_entry_of_type_for_quorum_hash(PLATFORM_TYPE, retired_hash)
            .is_none());

        // The walk resolves it from the earlier retained list, returning that list's height.
        let (resolved_height, resolved) = engine
            .quorum_entry_at_height(PLATFORM_TYPE, retired_hash, 208)
            .expect("retired quorum resolves from earlier list");
        assert_eq!(resolved_height, 148);
        assert_eq!(resolved.quorum_entry.quorum_public_key, retired.quorum_entry.quorum_public_key);
    }

    /// While still in the active set the quorum resolves from the nearest list directly,
    /// and below every list from the next list above.
    #[test]
    fn resolves_active_quorum_from_nearest_list() {
        let hash = QuorumHash::from_byte_array([0xAB; 32]);
        let mut engine = TestEngine::empty(Network::Mainnet);
        engine.masternode_lists.insert(148, list_with_quorums(148, &[quorum_entry(hash, 7)]));

        for height in [148, 100] {
            let (resolved_height, _) = engine
                .quorum_entry_at_height(PLATFORM_TYPE, hash, height)
                .expect("active quorum resolves");
            assert_eq!(resolved_height, 148, "at {height}");
        }
    }

    /// A lookup for an unknown hash, or at the highest height, finds nothing.
    #[test]
    fn returns_none_when_not_present() {
        let hash = QuorumHash::from_byte_array([0xAB; 32]);
        let mut engine = TestEngine::empty(Network::Mainnet);
        engine.masternode_lists.insert(148, list_with_quorums(148, &[quorum_entry(hash, 7)]));

        assert!(engine
            .quorum_entry_at_height(PLATFORM_TYPE, QuorumHash::from_byte_array([0xEE; 32]), 208)
            .is_none());
        assert!(engine.quorum_entry_at_height(PLATFORM_TYPE, hash, CoreBlockHeight::MAX).is_none());
    }

    /// Only a height whose walk-back span the lists hold, with no gap longer than a quorum's
    /// shortest life, proves a quorum absent. A `PLATFORM_TYPE` quorum lives at least 88 blocks
    /// and is read back 384 blocks. A rotating `LlmqtypeTestDIP0024` one lives at least 16.
    #[test_case(PLATFORM_TYPE, &[], 1000, false; "no lists")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 840, 920, 1000, 1080], 984, true; "walk-back down to the oldest list")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 840, 920, 1000, 1080], 1040, true; "between lists")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 840, 920, 1000, 1080], 1080, true; "at the newest list")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 840, 920, 1000, 1080], 1081, false; "above the newest list")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 840, 920, 1000, 1080], 980, false; "walk-back below the oldest list")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 848, 920, 1000], 1000, true; "lists a shortest life apart")]
    #[test_case(PLATFORM_TYPE, &[600, 680, 760, 849, 920, 1000], 1000, false; "lists further apart in the walk-back")]
    #[test_case(LLMQType::LlmqtypeTestDIP0024, &(800..=1008).step_by(16).collect::<Vec<_>>(), 1000, true; "rotating lists a shortest life apart")]
    #[test_case(LLMQType::LlmqtypeTestDIP0024, &(800..=1004).step_by(17).collect::<Vec<_>>(), 1000, false; "rotating lists further apart")]
    fn an_unknown_quorum_is_proven_absent_only_between_the_lists(
        llmq_type: LLMQType,
        heights: &[u32],
        height: u32,
        covered: bool,
    ) {
        let mut engine = TestEngine::empty(Network::Mainnet);
        for list_height in heights {
            engine.masternode_lists.insert(*list_height, list_with_quorums(*list_height, &[]));
        }

        assert_eq!(engine.lists_cover_height(llmq_type, height), covered);
    }

    /// An `Invalid` quorum is not returned, even though a list holds it.
    #[test]
    fn skips_invalid_entries() {
        let hash = QuorumHash::from_byte_array([0xAB; 32]);
        let mut engine = TestEngine::empty(Network::Mainnet);
        engine.masternode_lists.insert(148, list_with_quorums(148, &[quorum_entry(hash, 7)]));
        engine.set_quorum_status(
            PLATFORM_TYPE,
            hash,
            LLMQEntryVerificationStatus::Invalid(QuorumValidationError::InvalidQuorumPublicKey),
        );

        assert!(engine.quorum_entry_at_height(PLATFORM_TYPE, hash, 208).is_none());
    }

    /// The walk is floored at a few active windows below the lookup height: a quorum that only
    /// survives in a list older than the floor is treated as not found, while one within the window
    /// still resolves. This bounds a miss instead of scanning every accumulated list.
    #[test]
    fn does_not_walk_below_active_window_floor() {
        let span = PLATFORM_TYPE.active_window() * QUORUM_WALK_BACK_ACTIVE_WINDOWS;
        let height = span + 5_000;
        let floor = height - span;

        let within_hash = QuorumHash::from_byte_array([0x11; 32]);
        let below_hash = QuorumHash::from_byte_array([0x22; 32]);

        let mut engine = TestEngine::empty(Network::Mainnet);
        // One list just above the floor and one well below it.
        engine
            .masternode_lists
            .insert(floor + 100, list_with_quorums(floor + 100, &[quorum_entry(within_hash, 7)]));
        engine
            .masternode_lists
            .insert(floor - 100, list_with_quorums(floor - 100, &[quorum_entry(below_hash, 9)]));

        let (resolved_height, _) = engine
            .quorum_entry_at_height(PLATFORM_TYPE, within_hash, height)
            .expect("quorum within the window resolves");
        assert_eq!(resolved_height, floor + 100);

        assert!(
            engine.quorum_entry_at_height(PLATFORM_TYPE, below_hash, height).is_none(),
            "quorum below the floor must not be walked to"
        );
    }
}

#[cfg(test)]
mod shared_map_tests {
    use super::tests::{quorum_entry, PLATFORM_TYPE};
    use crate::sml_engine::test_support::TestEngine;
    use dashcore::network::message_sml::MnListDiff;
    use dashcore::prelude::CoreBlockHeight;
    use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
    use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
    use dashcore::sml::quorum_validation_error::QuorumValidationError;
    use dashcore::{BlockHash, QuorumHash};
    use std::sync::Arc;

    const TIP: CoreBlockHeight = 1_000_000;

    pub(super) fn insert_quorum(
        engine: &mut TestEngine,
        height: CoreBlockHeight,
        quorum: QualifiedQuorumEntry,
    ) {
        Arc::make_mut(&mut engine.masternode_lists.get_mut(&height).unwrap().quorums)
            .entry(PLATFORM_TYPE)
            .or_default()
            .insert(quorum.quorum_entry.quorum_hash, Arc::new(quorum));
    }

    /// Once `Verified`, a non-rotating quorum is not validated again. This one
    /// would fail if it were: it has too few signers for its type and there is
    /// no list at its work block.
    #[tokio::test]
    async fn a_verified_quorum_is_not_validated_again() {
        let quorum_height = TIP - 100;
        let quorum_hash =
            QuorumHash::from_byte_array(BlockHash::dummy(quorum_height).to_byte_array());
        let mut engine = TestEngine::dummy_with_lists(&[TIP]);
        engine.feed_block_height(quorum_height, BlockHash::dummy(quorum_height));
        insert_quorum(&mut engine, TIP, quorum_entry(quorum_hash, 1));
        engine.set_quorum_status(PLATFORM_TYPE, quorum_hash, LLMQEntryVerificationStatus::Verified);
        assert!(!engine.masternode_lists.contains_key(&(quorum_height - 8)));

        engine.verify_listed_quorums().await;

        assert_eq!(
            engine.quorum_status(PLATFORM_TYPE, quorum_hash),
            LLMQEntryVerificationStatus::Verified
        );
    }

    #[tokio::test]
    async fn applying_a_diff_verifies_the_newest_lists_quorums() {
        let quorum_hash = QuorumHash::from_byte_array([0x42; 32]);
        let mut engine = TestEngine::dummy_with_lists(&[TIP - 1]);
        engine.feed_block_height(TIP, BlockHash::dummy(TIP));
        insert_quorum(&mut engine, TIP - 1, quorum_entry(quorum_hash, 1));

        engine.apply_diff(MnListDiff::dummy_between(TIP - 1, TIP)).await.unwrap();

        assert_eq!(
            engine.quorum_status(PLATFORM_TYPE, quorum_hash),
            LLMQEntryVerificationStatus::Invalid(QuorumValidationError::InsufficientSigners {
                required: 8,
                found: 4,
            })
        );
    }

    #[tokio::test]
    async fn a_status_change_keeps_the_lists_that_shared_a_quorum_map_sharing() {
        let quorum_hash = QuorumHash::from_byte_array([0x42; 32]);
        let mut engine = TestEngine::dummy_with_lists(&[TIP - 2]);
        insert_quorum(&mut engine, TIP - 2, quorum_entry(quorum_hash, 1));
        for height in [TIP - 1, TIP] {
            engine.feed_block_height(height, BlockHash::dummy(height));
            engine.apply_and_prune(MnListDiff::dummy_between(height - 1, height)).await.unwrap();
        }

        engine.set_quorum_status(PLATFORM_TYPE, quorum_hash, LLMQEntryVerificationStatus::Verified);

        let lists: Vec<_> = engine.masternode_lists.values().collect();
        assert!(Arc::ptr_eq(&lists[0].quorums, &lists[1].quorums));
        assert!(Arc::ptr_eq(&lists[1].quorums, &lists[2].quorums));
        assert_eq!(
            engine.quorum_status(PLATFORM_TYPE, quorum_hash),
            LLMQEntryVerificationStatus::Verified
        );
    }
}

#[cfg(test)]
mod prune_tests {
    use super::shared_map_tests::insert_quorum;
    use super::tests::{quorum_entry, PLATFORM_TYPE};
    use super::*;
    use crate::sml_engine::test_support::TestEngine;
    use dashcore::network::message_sml::MnListDiff;
    use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
    use dashcore::{BlockHash, Network};
    use test_case::test_case;

    const TIP: CoreBlockHeight = 1_000_000;
    /// Within the window at `TIP` and below the next QRInfo's h-4c reach.
    const QR_INFO_BASE: CoreBlockHeight = 998_000;

    fn heights(engine: &TestEngine) -> Vec<CoreBlockHeight> {
        engine.masternode_lists.keys().copied().collect()
    }

    async fn extend(engine: &mut TestEngine, from: CoreBlockHeight, to: CoreBlockHeight) {
        engine.feed_block_height(to, BlockHash::dummy(to));
        engine.apply_diff(MnListDiff::dummy_between(from, to)).await.unwrap();
    }

    /// Platform's walk-back plus one active window, beyond 400_85's active window
    /// plus 8 (2312) and the QRInfo reach (1440).
    #[test]
    fn the_mainnet_window_reaches_platforms_walk_back_from_a_window_below_the_tip() {
        let engine = TestEngine::empty(Network::Mainnet);
        assert_eq!(engine.retention_window(), 5 * 576);
    }

    #[tokio::test]
    async fn pruning_keeps_platform_lookups_covered_for_a_window_below_the_tip() {
        let platform_type = Network::Mainnet.platform_type();
        let mut engine = TestEngine::dummy_with_lists(&[TIP]);
        let mut tip = TIP;
        for _ in 0..12 {
            let next = tip + platform_type.active_window() / 2;
            extend(&mut engine, tip, next).await;
            tip = next;
        }

        assert!(!engine.masternode_lists.contains_key(&TIP), "the oldest list is pruned");
        for lag in [0, 9, platform_type.active_window()] {
            assert!(engine.lists_cover_height(platform_type, tip - lag), "{lag} below the tip");
        }
    }

    /// The status of a quorum only a dropped list held goes with it.
    #[tokio::test]
    async fn a_diff_that_moves_the_tip_drops_the_lists_below_the_window() {
        let floor = TIP + 1 - TestEngine::dummy_with_lists(&[]).retention_window();
        let mut engine = TestEngine::dummy_with_lists(&[1_000, floor - 1, floor, TIP]);
        let dropped = QuorumHash::from_byte_array([1; 32]);
        let kept = QuorumHash::from_byte_array([2; 32]);
        for (height, hash) in [(1_000, dropped), (floor, kept)] {
            insert_quorum(&mut engine, height, quorum_entry(hash, 1));
            engine.set_quorum_status(PLATFORM_TYPE, hash, LLMQEntryVerificationStatus::Verified);
        }

        extend(&mut engine, TIP, TIP + 1).await;

        assert_eq!(heights(&engine), vec![floor, TIP, TIP + 1]);
        assert_eq!(
            engine.quorum_statuses().keys().collect::<Vec<_>>(),
            vec![&(PLATFORM_TYPE, kept)]
        );
    }

    /// Once the header chain follows another branch at `fork`, nothing built on
    /// the dropped blocks may answer for them: the lists above the fork go with
    /// the statuses of quorums only they held, and so does a rotated cycle whose
    /// base left the chain or whose commitments could have been mined above the fork.
    #[test_case(TIP - 1, true; "keeps a coinbase below the fork")]
    #[test_case(TIP, true; "keeps a coinbase at the fork")]
    #[test_case(TIP + 1, false; "drops a coinbase above the fork")]
    #[tokio::test]
    async fn truncating_above_a_fork_drops_what_the_dropped_blocks_built(
        coinbase_height: CoreBlockHeight,
        coinbase_kept: bool,
    ) {
        let fork = TIP;
        let window_end = Network::Mainnet.isd_llmq_type().dkg_window_at_cycle(0).mining_end;
        let mut engine = TestEngine::dummy_with_lists(&[fork - 100, fork, fork + 1, fork + 50]);
        let mined_below = fork - window_end;
        let mined_above = mined_below + 1;
        let left_the_chain = fork + 10;
        for base in [mined_below, mined_above, left_the_chain] {
            engine.feed_block_height(base, BlockHash::dummy(base));
            engine.rotated_quorums_per_cycle.insert(BlockHash::dummy(base), Default::default());
        }
        for height in [fork + 1, left_the_chain, fork + 50] {
            engine.forget_block(&BlockHash::dummy(height));
        }
        engine.latest_coinbase = Some(CoinbasePayload::dummy(coinbase_height));
        let dropped = QuorumHash::from_byte_array([1; 32]);
        let kept = QuorumHash::from_byte_array([2; 32]);
        for (height, hash) in [(fork + 1, dropped), (fork, kept)] {
            insert_quorum(&mut engine, height, quorum_entry(hash, 1));
            engine.set_quorum_status(PLATFORM_TYPE, hash, LLMQEntryVerificationStatus::Verified);
        }

        engine.truncate_above(fork).await;

        assert_eq!(engine.latest_coinbase.is_some(), coinbase_kept);

        assert_eq!(heights(&engine), vec![fork - 100, fork]);
        assert_eq!(
            engine.rotated_quorums_per_cycle.keys().collect::<Vec<_>>(),
            vec![&BlockHash::dummy(mined_below)]
        );
        assert_eq!(
            engine.quorum_statuses().keys().collect::<Vec<_>>(),
            vec![&(PLATFORM_TYPE, kept)]
        );
    }

    /// As a legacy QRInfo or a batch of work-block lists does.
    #[tokio::test]
    async fn diffs_sharing_an_older_base_all_apply() {
        let base = TIP - 10_000;
        let mut engine = TestEngine::dummy_with_lists(&[base, QR_INFO_BASE]);

        for to in [TIP - 100, TIP] {
            extend(&mut engine, base, to).await;
        }
        assert_eq!(heights(&engine), vec![base, QR_INFO_BASE, TIP - 100, TIP]);

        extend(&mut engine, TIP, TIP + 1).await;
        assert_eq!(heights(&engine), vec![QR_INFO_BASE, TIP - 100, TIP, TIP + 1]);
    }

    /// After a catch-up diff spanning more than the window, the old list is the
    /// only one at or below the next QRInfo's h-4c reach.
    #[tokio::test]
    async fn the_next_qr_info_base_survives_a_sparse_history() {
        let base = TIP - 10_000;
        let mut engine = TestEngine::dummy_with_lists(&[base, TIP]);

        extend(&mut engine, TIP, TIP + 1).await;

        assert_eq!(engine.qr_info_base_list(TIP + 1).map(|list| list.known_height), Some(base));
    }

    #[tokio::test]
    async fn pruning_drops_the_cycles_of_pruned_lists() {
        let old = 900_000;
        let kept = TIP - 100;
        let mut engine = TestEngine::dummy_with_lists(&[old, QR_INFO_BASE, kept, TIP]);
        for height in [old, kept] {
            engine.rotated_quorums_per_cycle.insert(BlockHash::dummy(height), Default::default());
        }

        engine.prune_after_extending(kept).await;

        assert_eq!(heights(&engine), vec![QR_INFO_BASE, kept, TIP]);
        assert_eq!(
            engine.rotated_quorums_per_cycle.keys().collect::<Vec<_>>(),
            vec![&BlockHash::dummy(kept)]
        );
    }

    /// The two ChainLocks of `chain_lock_verification`, after pruning its fixture.
    #[tokio::test]
    async fn prune_keeps_what_chain_locks_near_the_tip_verify_against() {
        use dashcore::ChainLock;

        let mut engine = TestEngine::mainnet_fixture();
        let before = engine.masternode_lists.len();
        let tip = engine.latest_masternode_list().unwrap().known_height;
        engine.prune_after_extending(tip - 1).await;
        assert!(engine.masternode_lists.len() < before);

        for chain_lock in ChainLock::mainnet_fixture_pair() {
            engine.verify_chain_lock(&chain_lock).unwrap();
        }
    }
}
