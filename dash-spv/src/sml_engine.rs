mod helpers;
mod rotated_quorum_construction;
mod snapshot_codec;
mod validation;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::ops::Bound;
use std::sync::Arc;

use crate::error::{StorageError, StorageResult, SyncError};
use crate::storage::BlockHeaderStorage;
use crate::validation::MasternodeListValidator;
use dashcore::bls_sig_utils::{BLSSignature, BlsScheme};
use dashcore::network::constants::NetworkExt;
use dashcore::network::message_qrinfo::{QRInfo, QuorumSnapshot};
use dashcore::network::message_sml::MnListDiff;
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::error::SmlError;
use dashcore::sml::llmq_entry_verification::{
    LLMQEntryVerificationSkipStatus, LLMQEntryVerificationStatus,
};
use dashcore::sml::llmq_type::devnet_isd_type_override;
use dashcore::sml::llmq_type::network::NetworkLLMQExt;
use dashcore::sml::llmq_type::{LLMQType, QUORUM_MEMBER_LIST_OFFSET};
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::sml::quorum_entry::qualified_quorum_entry::VerifyingChainLockSignaturesType;
use dashcore::sml::quorum_validation_error::QuorumValidationError;
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::transaction::special_transaction::quorum_commitment::QuorumEntry;
use dashcore::{BlockHash, QuorumHash};
use dashcore::{Network, Transaction};
use tokio::sync::RwLock;

/// Blocks between a rotation cycle's base and its work block (Dash Core's `WORK_DIFF_DEPTH`).
pub const WORK_DIFF_DEPTH: u32 = 8;

/// What feeding a QRInfo to the masternode list engine settled for the active
/// rotation set it served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QRInfoFeedResult {
    /// Rotated quorums in `last_commitment_per_index`.
    pub rotated_quorum_count: usize,
    /// Rotated quorums an active set of this network's rotation type holds.
    pub expected_rotated_quorum_count: usize,
    /// Rotated quorums that settled as `Verified`.
    pub fully_verified_count: usize,
    /// Height of the cycle this call stored, `None` when it stored none.
    pub stored_cycle_height: Option<CoreBlockHeight>,
    /// Height of the served cycle when the engine holds every configured signing slot.
    pub complete_cycle_height: Option<CoreBlockHeight>,
}

impl QRInfoFeedResult {
    /// `true` when the QRInfo carried the whole active set and every quorum of
    /// it verified. A peer may serve fewer, which leaves the rest unproven.
    pub fn all_fully_verified(&self) -> bool {
        self.expected_rotated_quorum_count > 0
            && self.rotated_quorum_count == self.expected_rotated_quorum_count
            && self.fully_verified_count == self.rotated_quorum_count
    }
}

/// `true` when the cycle holds a quorum of `isd_type` for every active slot. A cycle
/// holds only verified quorums.
fn fills_every_slot(quorums: &BTreeMap<u16, QualifiedQuorumEntry>, isd_type: LLMQType) -> bool {
    quorums.len() == isd_type.active_quorum_count() as usize
        && quorums.values().all(|quorum| quorum.quorum_entry.llmq_type == isd_type)
}

/// Why the engine did not take a diff or a QRInfo.
#[derive(Debug, thiserror::Error)]
pub enum FeedError<E> {
    /// The header chain could not be read, so the message was not judged.
    /// The fault is ours: the message may well be taken once it reads again.
    #[error("Could not read the header chain: {0}")]
    HeaderStorage(StorageError),
    /// The engine refused the message for the reason given. A reason can be
    /// a gap of ours rather than a fault of the message: a block our header
    /// chain does not hold, or a base list the engine lacks.
    #[error(transparent)]
    Refused(#[from] E),
}

impl FeedError<SmlError> {
    /// Whether the refusal proves the peer sent a bad diff. Only a diff that contradicts itself
    /// or its block header does. Any other refusal can come from our side, such as a missing or
    /// stale base list, a bug, or network-specific activation heights.
    pub(crate) fn blames_peer(&self) -> bool {
        match self {
            FeedError::Refused(
                SmlError::InvalidCoinbaseProof(_) | SmlError::InvalidIndexInSignatureSet(_),
            ) => true,
            // `IncompleteMnListDiff` also fires on honest diffs: a list from genesis to a block
            // before any masternode registered is empty, and Core sends it that way.
            FeedError::HeaderStorage(_)
            | FeedError::Refused(
                SmlError::BlockHashLookupFailed(_)
                | SmlError::MissingStartMasternodeList(_)
                | SmlError::BaseBlockHashMismatch {
                    ..
                }
                | SmlError::BaseBlockNotGenesis(_)
                | SmlError::CorruptedCodeExecution(_)
                | SmlError::IncompleteMnListDiff
                | SmlError::IncompleteSignatureSet
                | SmlError::CoinbaseCommitmentMismatch(_),
            ) => false,
        }
    }
}

impl<E: Display> FeedError<E> {
    pub(crate) fn into_sync_error(self) -> SyncError {
        match self {
            FeedError::HeaderStorage(e) => SyncError::Storage(e),
            FeedError::Refused(e) => SyncError::MasternodeSyncFailed(e.to_string()),
        }
    }
}

impl From<StorageError> for FeedError<SmlError> {
    fn from(error: StorageError) -> Self {
        FeedError::HeaderStorage(error)
    }
}

impl From<StorageError> for FeedError<QuorumValidationError> {
    fn from(error: StorageError) -> Self {
        FeedError::HeaderStorage(error)
    }
}

impl From<FeedError<SmlError>> for FeedError<QuorumValidationError> {
    fn from(error: FeedError<SmlError>) -> Self {
        match error {
            FeedError::HeaderStorage(e) => FeedError::HeaderStorage(e),
            FeedError::Refused(e) => FeedError::Refused(e.into()),
        }
    }
}

pub struct MasternodeListEngine<H: BlockHeaderStorage> {
    headers: Arc<RwLock<H>>,
    pub masternode_lists: BTreeMap<CoreBlockHeight, MasternodeList>,
    rotated_quorums_per_cycle: BTreeMap<BlockHash, BTreeMap<u16, QualifiedQuorumEntry>>,
    /// Each list's block hash and the ChainLock its coinbase carries for
    /// member selection (`None` for none), recorded when the list is taken
    /// from a diff and dropped with the list. Not in the snapshot.
    coinbase_chain_locks: BTreeMap<CoreBlockHeight, (BlockHash, Option<BLSSignature>)>,
    network: Network,
    validator: Option<MasternodeListValidator<H>>,
    latest_coinbase: Option<CoinbasePayload>,
    /// The verification status of each quorum the lists hold, one for all lists.
    quorum_statuses: QuorumStatuses,
}

/// Verification statuses by quorum type and hash. A quorum with none is `Unknown`.
pub type QuorumStatuses = BTreeMap<(LLMQType, QuorumHash), LLMQEntryVerificationStatus>;

/// The most quorums of `llmq_type` a run of `blocks` blocks can add: one per
/// mining window it overlaps, and never more than are active at once.
fn max_new_quorums(llmq_type: LLMQType, blocks: CoreBlockHeight) -> usize {
    let window = llmq_type.dkg_window_at_cycle(0);
    let span = blocks.saturating_add(window.mining_end - window.mining_start);
    let windows = span.saturating_sub(1) / llmq_type.dkg_interval() + 1;
    windows.min(llmq_type.active_quorum_count()) as usize
}

/// A cycle's quorums keyed by quorum index. Rejects a missing, out-of-range or
/// duplicate index. A cycle may lack indices: an IS lock selecting one fails
/// with `QuorumIndexNotFound`.
fn build_cycle_quorum_map(
    quorums: Vec<QualifiedQuorumEntry>,
    rotation_quorum_type: LLMQType,
) -> Result<BTreeMap<u16, QualifiedQuorumEntry>, QuorumValidationError> {
    let expected = rotation_quorum_type.active_quorum_count() as usize;
    let mut map = BTreeMap::new();
    for quorum in quorums {
        let quorum_index = quorum.quorum_entry.quorum_index.ok_or(
            QuorumValidationError::RequiredQuorumIndexNotPresent(quorum.quorum_entry.quorum_hash),
        )?;
        let key = u16::try_from(quorum_index).ok().filter(|key| (*key as usize) < expected).ok_or(
            QuorumValidationError::InvalidQuorumIndex {
                quorum_hash: quorum.quorum_entry.quorum_hash,
                index: quorum_index,
            },
        )?;
        if map.contains_key(&key) {
            return Err(QuorumValidationError::CorruptedCodeExecution(format!(
                "duplicate quorum_index {key} in rotation cycle"
            )));
        }
        map.insert(key, quorum);
    }
    Ok(map)
}

/// The ChainLock `coinbase_tx`, the coinbase of the block at `height`, carries
/// for member selection, as Dash Core's `GetNonNullCoinbaseChainlock` reads it
/// (`src/evo/cbtx.cpp:200-211`). A payload of a version newer than this
/// library decodes is read as far as it knows the layout, see
/// [`CoinbasePayload::from_coinbase_tx`].
fn valid_coinbase_chain_lock(
    coinbase_tx: &Transaction,
    height: CoreBlockHeight,
) -> Option<BLSSignature> {
    let payload = CoinbasePayload::from_coinbase_tx(coinbase_tx)?;
    let signature = payload.chain_lock_candidate(height)?;
    signature.as_scheme(BlsScheme::Modern).is_valid().then_some(signature)
}

/// Cycle base (the height of quorum index 0) of a rotated quorum mined at
/// `quorum_block_height`. The index comes from the wire, so it is accepted only
/// while it names an active slot and lands the base on a DKG interval boundary.
fn rotated_cycle_base_height(
    quorum: &QuorumEntry,
    quorum_block_height: CoreBlockHeight,
) -> Option<CoreBlockHeight> {
    let quorum_index = u32::try_from(quorum.quorum_index?).ok()?;
    if quorum_index >= quorum.llmq_type.active_quorum_count() {
        return None;
    }
    let cycle_base = quorum_block_height.checked_sub(quorum_index)?;
    (quorum.llmq_type.get_cycle_base_height(cycle_base) == cycle_base).then_some(cycle_base)
}

/// The quarter work block heights of the `llmq_type` cycle based at `B`, whose
/// DKG interval is `c`, oldest first: `[B-3c-8, B-2c-8, B-c-8, B-8]`. `None`
/// below genesis.
fn cycle_quarter_work_heights(
    cycle_base: CoreBlockHeight,
    llmq_type: LLMQType,
) -> [Option<CoreBlockHeight>; 4] {
    let interval = llmq_type.dkg_interval();
    [3, 2, 1, 0]
        .map(|cycles_back: u32| cycle_base.checked_sub(cycles_back * interval + WORK_DIFF_DEPTH))
}

/// An engine's lists, rotated cycles, coinbase ChainLocks, latest coinbase and quorum statuses.
type ListsAndCycles = (
    BTreeMap<CoreBlockHeight, MasternodeList>,
    BTreeMap<BlockHash, BTreeMap<u16, QualifiedQuorumEntry>>,
    BTreeMap<CoreBlockHeight, (BlockHash, Option<BLSSignature>)>,
    Option<CoinbasePayload>,
    QuorumStatuses,
);

/// The lists, rotated cycles, coinbase ChainLocks, latest coinbase and quorum
/// statuses of an engine as a QRInfo feed found them, put back when this drops unless the
/// feed's changes are kept: a feed that fails or is dropped part way leaves the
/// engine as it was. The copy shares the lists' maps; the few stored cycles are
/// copied.
struct QRInfoRollback<'a, H: BlockHeaderStorage> {
    engine: &'a mut MasternodeListEngine<H>,
    saved: Option<ListsAndCycles>,
}

impl<'a, H: BlockHeaderStorage> QRInfoRollback<'a, H> {
    fn new(engine: &'a mut MasternodeListEngine<H>) -> Self {
        let saved = (
            engine.masternode_lists.clone(),
            engine.rotated_quorums_per_cycle.clone(),
            engine.coinbase_chain_locks.clone(),
            engine.latest_coinbase.clone(),
            engine.quorum_statuses.clone(),
        );
        Self {
            engine,
            saved: Some(saved),
        }
    }

    /// Keeps what the feed changed.
    fn keep(mut self) {
        self.saved = None;
    }
}

impl<H: BlockHeaderStorage> Drop for QRInfoRollback<'_, H> {
    fn drop(&mut self) {
        if let Some((
            masternode_lists,
            rotated_quorums_per_cycle,
            coinbase_chain_locks,
            latest_coinbase,
            quorum_statuses,
        )) = self.saved.take()
        {
            self.engine.masternode_lists = masternode_lists;
            self.engine.rotated_quorums_per_cycle = rotated_quorums_per_cycle;
            self.engine.coinbase_chain_locks = coinbase_chain_locks;
            self.engine.latest_coinbase = latest_coinbase;
            self.engine.quorum_statuses = quorum_statuses;
        }
    }
}

impl<H: BlockHeaderStorage> MasternodeListEngine<H> {
    /// An empty engine for `network` that looks block heights up in `headers`.
    pub fn new(network: Network, headers: Arc<RwLock<H>>) -> Self {
        let validator = MasternodeListValidator::new(Arc::clone(&headers));
        Self::with_validator(network, headers, Some(validator))
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_without_validation(network: Network, headers: Arc<RwLock<H>>) -> Self {
        Self::with_validator(network, headers, None)
    }

    fn with_validator(
        network: Network,
        headers: Arc<RwLock<H>>,
        validator: Option<MasternodeListValidator<H>>,
    ) -> Self {
        Self {
            headers,
            masternode_lists: BTreeMap::new(),
            rotated_quorums_per_cycle: BTreeMap::new(),
            coinbase_chain_locks: BTreeMap::new(),
            network,
            validator,
            latest_coinbase: None,
            quorum_statuses: BTreeMap::new(),
        }
    }

    /// The coinbase payload of the newest block a validated diff proved it in.
    pub fn latest_coinbase(&self) -> Option<&CoinbasePayload> {
        self.latest_coinbase.as_ref()
    }

    /// The engine's lists, rotated cycles, latest coinbase and quorum statuses as bytes, see
    /// [`Self::from_snapshot`].
    pub fn snapshot(&self) -> Result<Vec<u8>, bincode::error::EncodeError> {
        bincode::encode_to_vec(self, snapshot_codec::config())
    }

    /// Returns an engine holding the lists, rotated cycles, latest coinbase and quorum
    /// statuses [`Self::snapshot`] encoded. A cycle is restored only when one restored
    /// list holds every entry of it.
    pub fn from_snapshot(
        network: Network,
        headers: Arc<RwLock<H>>,
        bytes: &[u8],
    ) -> Result<Self, bincode::error::DecodeError> {
        let (engine, read) = bincode::decode_from_slice_with_context(
            bytes,
            snapshot_codec::config(),
            (network, headers),
        )?;

        if read != bytes.len() {
            return Err(bincode::error::DecodeError::Other("trailing bytes after the snapshot"));
        }

        Ok(engine)
    }

    /// The height of `block_hash` in the header chain, `None` when the chain
    /// does not hold it. The genesis block, and the all-zero hash standing for
    /// it, is at 0 even when the chain starts at a checkpoint. Fails when the
    /// header storage cannot be read, which says nothing about the block.
    pub async fn height_of(
        &self,
        block_hash: &BlockHash,
    ) -> StorageResult<Option<CoreBlockHeight>> {
        if *block_hash == BlockHash::all_zeros()
            || self.network.known_genesis_block_hash() == *block_hash
        {
            return Ok(Some(0));
        }
        self.headers.read().await.get_header_height_by_hash(block_hash).await
    }

    /// [`Self::height_of`] for callers that treat a block whose height could
    /// not be read like one the header chain does not hold. The storage error
    /// is logged.
    pub(crate) async fn height_if_known(&self, block_hash: &BlockHash) -> Option<CoreBlockHeight> {
        self.height_of(block_hash).await.unwrap_or_else(|e| {
            tracing::warn!("Could not look up the height of {block_hash}: {e}");
            None
        })
    }

    /// [`Self::height_of`] for a block a diff names and cannot be applied
    /// without: refuses the diff when the header chain does not hold the
    /// block, and fails with [`FeedError::HeaderStorage`] when the chain
    /// cannot be read.
    async fn required_height_of(
        &self,
        block_hash: &BlockHash,
    ) -> Result<CoreBlockHeight, FeedError<SmlError>> {
        self.height_of(block_hash)
            .await
            .inspect_err(|e| tracing::warn!("Could not look up the height of {block_hash}: {e}"))?
            .ok_or(FeedError::Refused(SmlError::BlockHashLookupFailed(*block_hash)))
    }

    /// The hash of the block at `height` in the header chain, `None` when the
    /// chain holds none there. Fails when the header storage cannot be read.
    async fn hash_at(&self, height: CoreBlockHeight) -> StorageResult<Option<BlockHash>> {
        Ok(self.headers.read().await.get_header(height).await?.map(|header| *header.hash()))
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// The list at or below `height` and the next one above it.
    pub fn masternode_lists_around_height(
        &self,
        height: CoreBlockHeight,
    ) -> (Option<&MasternodeList>, Option<&MasternodeList>) {
        (
            self.masternode_lists.range(..=height).next_back().map(|(_, list)| list),
            self.masternode_lists
                .range((Bound::Excluded(height), Bound::Unbounded))
                .next()
                .map(|(_, list)| list),
        )
    }

    pub fn latest_masternode_list(&self) -> Option<&MasternodeList> {
        self.masternode_lists.last_key_value().map(|(_, list)| list)
    }

    /// The rotated quorums of the cycle `cycle_hash`, by quorum index.
    pub fn rotated_quorums_of_cycle(
        &self,
        cycle_hash: &BlockHash,
    ) -> Option<&BTreeMap<u16, QualifiedQuorumEntry>> {
        self.rotated_quorums_per_cycle.get(cycle_hash)
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn rotated_quorums_per_cycle(
        &self,
    ) -> &BTreeMap<BlockHash, BTreeMap<u16, QualifiedQuorumEntry>> {
        &self.rotated_quorums_per_cycle
    }

    /// The `(base, target)` diffs that bring the work-block list of every
    /// non-rotating quorum of every list still to validate, oldest first.
    /// A retired quorum type is never validated, so it needs none. Fails when
    /// the header storage cannot read a block it looks up.
    pub(crate) async fn missing_work_block_list_requests(
        &self,
    ) -> StorageResult<Vec<(BlockHash, BlockHash)>> {
        let work_heights = self.work_heights_awaiting_validation(|_, _| true).await?;
        self.work_block_list_requests(work_heights.into_keys()).await
    }

    /// [`Self::missing_work_block_list_requests`] for only the quorums `diff`
    /// adds, so that a tip update asks once for each quorum it brings rather
    /// than again for every quorum still unverified. Requests are capped per
    /// update at the quorums of each type its blocks can bring, newest first.
    /// The lists they fetch age out like any other, see
    /// [`Self::prune_after_extending`].
    pub(crate) async fn missing_work_block_list_requests_for(
        &self,
        diff: &MnListDiff,
    ) -> StorageResult<Vec<(BlockHash, BlockHash)>> {
        let added: BTreeSet<(LLMQType, QuorumHash)> =
            diff.new_quorums.iter().map(|quorum| (quorum.llmq_type, quorum.quorum_hash)).collect();
        let mut work_heights = self
            .work_heights_awaiting_validation(|llmq_type, quorum_hash| {
                added.contains(&(*llmq_type, *quorum_hash))
            })
            .await?;
        let blocks = match (
            self.height_if_known(&diff.base_block_hash).await,
            self.height_if_known(&diff.block_hash).await,
        ) {
            (Some(base), Some(target)) => target.saturating_sub(base),
            _ => 0,
        };
        let mut per_type: BTreeMap<LLMQType, Vec<(CoreBlockHeight, QuorumHash)>> = BTreeMap::new();
        for (height, quorums) in &work_heights {
            for (llmq_type, quorum_hash) in quorums {
                per_type.entry(*llmq_type).or_default().push((*height, *quorum_hash));
            }
        }
        for (llmq_type, mut quorums) in per_type {
            quorums.sort_unstable_by(|a, b| b.cmp(a));
            for (height, quorum_hash) in
                quorums.into_iter().skip(max_new_quorums(llmq_type, blocks))
            {
                tracing::warn!(
                    "Not asking for the work-block list of quorum {quorum_hash}: over the cap"
                );
                if let Some(quorums) = work_heights.get_mut(&height) {
                    quorums.remove(&(llmq_type, quorum_hash));
                }
            }
        }
        work_heights.retain(|_, quorums| !quorums.is_empty());

        self.work_block_list_requests(work_heights.into_keys()).await
    }

    /// The work heights of the non-rotating quorums of every list still to
    /// validate that `wanted` selects, with the quorums waiting on each. Fails
    /// when the header storage cannot read a quorum's block.
    async fn work_heights_awaiting_validation(
        &self,
        wanted: impl Fn(&LLMQType, &QuorumHash) -> bool,
    ) -> StorageResult<BTreeMap<CoreBlockHeight, BTreeSet<(LLMQType, QuorumHash)>>> {
        let mut work_heights: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        let Some(tip) = self.latest_masternode_list().map(|list| list.known_height) else {
            return Ok(work_heights);
        };
        let mut seen = BTreeSet::new();
        for (llmq_type, quorums) in
            self.masternode_lists.values().flat_map(|list| list.quorums.iter())
        {
            if llmq_type.is_rotating_quorum_type()
                || self.network.should_skip_quorum_type(llmq_type, tip)
            {
                continue;
            }
            for quorum_hash in quorums.keys() {
                let awaits_validation = matches!(
                    self.quorum_status(*llmq_type, *quorum_hash),
                    LLMQEntryVerificationStatus::Unknown | LLMQEntryVerificationStatus::Skipped(_)
                );
                if !awaits_validation
                    || !wanted(llmq_type, quorum_hash)
                    || !seen.insert((*llmq_type, *quorum_hash))
                {
                    continue;
                }
                let Some(height) = self.height_of(quorum_hash).await? else {
                    tracing::warn!("No height for quorum {quorum_hash}, skipping it");
                    continue;
                };
                work_heights
                    .entry(height.saturating_sub(QUORUM_MEMBER_LIST_OFFSET))
                    .or_default()
                    .insert((*llmq_type, *quorum_hash));
            }
        }
        Ok(work_heights)
    }

    /// The `(base, target)` diffs that bring the lists at
    /// `work_heights` the engine lacks, each from the nearest lower list it
    /// holds. Fails when the header storage cannot read a work block. A list held without its coinbase
    /// ChainLock, as after a restart, is asked for from its own block, which
    /// Dash Core serves (`src/evo/smldiff.cpp:181-183`).
    async fn work_block_list_requests(
        &self,
        work_heights: impl IntoIterator<Item = CoreBlockHeight>,
    ) -> StorageResult<Vec<(BlockHash, BlockHash)>> {
        let mut requests = Vec::new();
        for height in work_heights {
            if let Some(list) = self.masternode_lists.get(&height) {
                if self.coinbase_chain_lock(height, &list.block_hash).is_none() {
                    requests.push((list.block_hash, list.block_hash));
                }
                continue;
            }
            let Some(target) = self.hash_at(height).await? else {
                tracing::warn!("No block at work height {height}, skipping it");
                continue;
            };
            let base = self
                .masternode_lists
                .range(..height)
                .next_back()
                .map_or(BlockHash::all_zeros(), |(_, list)| list.block_hash);
            requests.push((base, target));
        }
        Ok(requests)
    }

    /// The coinbase ChainLock recorded for the block `block_hash` at `height`:
    /// `None` when none is recorded for that block, `Some(None)` when its
    /// coinbase carries none.
    fn coinbase_chain_lock(
        &self,
        height: CoreBlockHeight,
        block_hash: &BlockHash,
    ) -> Option<Option<BLSSignature>> {
        self.coinbase_chain_locks
            .get(&height)
            .filter(|(recorded, _)| recorded == block_hash)
            .map(|(_, chain_lock)| *chain_lock)
    }

    /// Returns the ChainLock a quorum modifier is built from for the work block `block_hash` at
    /// `height`: its coinbase ChainLock, or all-zero when the coinbase carries none. `None` when
    /// no coinbase ChainLock is recorded for that block.
    fn work_block_chain_lock(
        &self,
        height: CoreBlockHeight,
        block_hash: &BlockHash,
    ) -> Option<BLSSignature> {
        self.coinbase_chain_lock(height, block_hash)
            .map(|chain_lock| chain_lock.unwrap_or(BLSSignature::from([0; 96])))
    }

    /// Returns the stored rotated quorum with the type, quorum hash and entry
    /// hash of `listed`, if any.
    fn known_qualified_quorum_entry(
        &self,
        listed: &QualifiedQuorumEntry,
    ) -> Option<QualifiedQuorumEntry> {
        self.rotated_quorums_per_cycle
            .values()
            .find_map(|qualified_entries| {
                qualified_entries.values().find(|qualified_entry| {
                    qualified_entry.quorum_entry.quorum_hash == listed.quorum_entry.quorum_hash
                        && qualified_entry.quorum_entry.llmq_type == listed.quorum_entry.llmq_type
                        && qualified_entry.entry_hash == listed.entry_hash
                })
            })
            .cloned()
    }

    /// Returns the served active set as the list at the QRInfo's tip holds it.
    /// Refuses with [`QuorumValidationError::CommitmentNotInList`] any served
    /// entry the list does not hold with the same entry hash.
    fn active_set_from_tip_list(
        &self,
        served: Vec<QuorumEntry>,
        tip_block_hash: BlockHash,
    ) -> Result<Vec<QualifiedQuorumEntry>, QuorumValidationError> {
        let tip_list =
            self.masternode_lists.values().rev().find(|list| list.block_hash == tip_block_hash);
        served
            .into_iter()
            .map(|entry| {
                tip_list
                    .and_then(|list| list.quorums.get(&entry.llmq_type)?.get(&entry.quorum_hash))
                    .filter(|listed| listed.entry_hash == entry.calculate_entry_hash())
                    .map(|listed| (**listed).clone())
                    .ok_or(QuorumValidationError::CommitmentNotInList {
                        quorum_hash: entry.quorum_hash,
                        block_hash: tip_block_hash,
                    })
            })
            .collect()
    }

    /// Stores the previous cycle, the active set of the list at the h work
    /// block, so IS locks of that cycle verify after a fresh sync. Best effort:
    /// a quorum that does not verify is left out on its own, and bad data is
    /// only rejected on the current-cycle path. Fails only when the header
    /// storage cannot be read.
    async fn validate_and_store_previous_cycle_quorums(
        &mut self,
        work_height: CoreBlockHeight,
        snapshots: &BTreeMap<BlockHash, QuorumSnapshot>,
    ) -> StorageResult<()> {
        let isd_type = self.network.isd_llmq_type();
        let Some(quorums_of_type) =
            self.masternode_lists.get(&work_height).and_then(|list| list.quorums.get(&isd_type))
        else {
            return Ok(());
        };
        let Some((cycle_hash, _)) =
            self.active_set_cycle(quorums_of_type.values().map(|q| &**q).collect()).await?
        else {
            return Ok(());
        };
        if self.is_cycle_fully_verified(&cycle_hash) {
            return Ok(());
        }
        let mut entries = Vec::with_capacity(quorums_of_type.len());
        for quorum in quorums_of_type.values() {
            let mut entry = (**quorum).clone();
            entry.verifying_chain_lock_signature = self.quarter_sigs(&entry.quorum_entry).await?;
            entries.push(entry);
        }

        let statuses =
            self.rotated_quorum_statuses(&entries.iter().collect::<Vec<_>>(), snapshots).await;
        entries.retain(|entry| {
            let status = statuses.get(&entry.quorum_entry.quorum_hash).cloned().unwrap_or_default();
            let verified = status == LLMQEntryVerificationStatus::Verified;
            if !verified {
                tracing::debug!(
                    "Previous-cycle quorum {} at cycle {cycle_hash} not validated ({status}), leaving it out",
                    entry.quorum_entry.quorum_hash,
                );
            }
            verified
        });
        if entries.is_empty() {
            return Ok(());
        }
        for entry in &entries {
            self.set_quorum_status(
                isd_type,
                entry.quorum_entry.quorum_hash,
                LLMQEntryVerificationStatus::Verified,
            );
        }
        match self.store_cycle_if_fully_verified(cycle_hash, entries, isd_type).await {
            Err(FeedError::HeaderStorage(e)) => return Err(e),
            Err(FeedError::Refused(e)) => {
                tracing::warn!("Previous cycle {cycle_hash} could not be stored: {e}")
            }
            Ok(_) => {}
        }
        Ok(())
    }

    /// `true` when the stored cycle has a `Verified` quorum of the configured type for
    /// every active slot. A partial or foreign-type cycle stays open so a later QRInfo
    /// can complete it.
    fn is_cycle_fully_verified(&self, cycle_hash: &BlockHash) -> bool {
        let isd_type = self.network.isd_llmq_type();
        self.rotated_quorums_per_cycle
            .get(cycle_hash)
            .is_some_and(|existing| fills_every_slot(existing, isd_type))
    }

    /// Keeps the restored cycles whose quorums are all held by one restored list
    /// with the same entry hash.
    fn retain_listed_cycles(&mut self) {
        let lists = &self.masternode_lists;
        self.rotated_quorums_per_cycle.retain(|_, cycle| {
            lists.values().any(|list| {
                cycle.values().all(|stored| {
                    list.quorums
                        .get(&stored.quorum_entry.llmq_type)
                        .and_then(|quorums| quorums.get(&stored.quorum_entry.quorum_hash))
                        .is_some_and(|listed| {
                            listed.entry_hash == stored.quorum_entry.calculate_entry_hash()
                        })
                })
            })
        });
    }

    /// Merges verified quorums of `cycle_key` and `rotation_quorum_type` into an incomplete
    /// cycle, returning its height when any are stored.
    async fn store_cycle_if_fully_verified(
        &mut self,
        cycle_key: BlockHash,
        qualified_last_commitment_per_index: Vec<QualifiedQuorumEntry>,
        rotation_quorum_type: LLMQType,
    ) -> Result<Option<CoreBlockHeight>, FeedError<QuorumValidationError>> {
        if self.is_cycle_fully_verified(&cycle_key) {
            return Ok(None);
        }
        let Some(height) = self.height_of(&cycle_key).await? else {
            return Ok(None);
        };
        let cycle_map =
            build_cycle_quorum_map(qualified_last_commitment_per_index, rotation_quorum_type)?;
        // A slot holds an older cycle's quorum until this cycle's commitment for it is
        // mined, or for good when its DKG failed. Dash Core labels that quorum's locks
        // with its own cycle, so it never verifies a lock of this one.
        let mut own_quorums = BTreeMap::new();
        for (index, quorum) in cycle_map {
            if quorum.quorum_entry.llmq_type == rotation_quorum_type
                && self
                    .quorum_status(quorum.quorum_entry.llmq_type, quorum.quorum_entry.quorum_hash)
                    == LLMQEntryVerificationStatus::Verified
                && self.rotated_quorum_cycle_base(&quorum.quorum_entry).await? == Some(height)
            {
                own_quorums.insert(index, quorum);
            }
        }
        if own_quorums.is_empty() {
            return Ok(None);
        }
        let stored = self.rotated_quorums_per_cycle.entry(cycle_key).or_default();
        stored.retain(|_, quorum| quorum.quorum_entry.llmq_type == rotation_quorum_type);
        stored.extend(own_quorums);
        Ok(Some(height))
    }

    async fn rotated_quorum_cycle_base(
        &self,
        quorum: &QuorumEntry,
    ) -> StorageResult<Option<CoreBlockHeight>> {
        let height = self.height_of(&quorum.quorum_hash).await?;
        Ok(height.and_then(|height| rotated_cycle_base_height(quorum, height)))
    }

    async fn quarter_work_heights(
        &self,
        quorum: &QuorumEntry,
    ) -> StorageResult<Option<[CoreBlockHeight; 4]>> {
        let Some(cycle_base) = self.rotated_quorum_cycle_base(quorum).await? else {
            return Ok(None);
        };
        let [Some(h3), Some(h2), Some(h1), Some(h0)] =
            cycle_quarter_work_heights(cycle_base, quorum.llmq_type)
        else {
            return Ok(None);
        };
        Ok(Some([h3, h2, h1, h0]))
    }

    /// Returns the ChainLocks of a rotated quorum's quarter work blocks, oldest first, as the
    /// stored entry carries them. `None` unless every quarter's list is held with its coinbase
    /// ChainLock recorded.
    async fn quarter_sigs(
        &self,
        quorum: &QuorumEntry,
    ) -> StorageResult<Option<VerifyingChainLockSignaturesType>> {
        let Some(work_heights) = self.quarter_work_heights(quorum).await? else {
            return Ok(None);
        };
        let [Some(h3), Some(h2), Some(h1), Some(h0)] = work_heights.map(|work_height| {
            let list = self.masternode_lists.get(&work_height)?;
            self.work_block_chain_lock(work_height, &list.block_hash)
        }) else {
            return Ok(None);
        };
        Ok(Some(VerifyingChainLockSignaturesType::Rotating([h3, h2, h1, h0])))
    }

    /// The configured rotation type, or on a devnet without an override, the
    /// rotating type the peer serves.
    fn rotation_quorum_type(&self, served: &[QuorumEntry]) -> LLMQType {
        let configured = self.network.isd_llmq_type();
        if self.network != Network::Devnet || devnet_isd_type_override().is_some() {
            return configured;
        }
        served
            .iter()
            .map(|quorum| quorum.llmq_type)
            .find(|llmq_type| llmq_type.is_rotating_quorum_type())
            .unwrap_or(configured)
    }

    /// The hash and height of the newest cycle base in an active set. A failed DKG
    /// leaves an older cycle's quorum at its index, so a set can span cycles, and the
    /// newest one is the cycle the set is active for.
    async fn active_set_cycle(
        &self,
        entries: Vec<&QualifiedQuorumEntry>,
    ) -> StorageResult<Option<(QuorumHash, CoreBlockHeight)>> {
        let mut newest_cycle_base = None;
        for entry in entries {
            let cycle_base = self.rotated_quorum_cycle_base(&entry.quorum_entry).await?;
            newest_cycle_base = newest_cycle_base.max(cycle_base);
        }
        match newest_cycle_base {
            Some(cycle_base) => Ok(self.hash_at(cycle_base).await?.map(|hash| (hash, cycle_base))),
            None => Ok(None),
        }
    }

    /// Applies a QRInfo's diffs, then validates and stores its active rotation
    /// set and the previous cycle's. An invalid current-cycle quorum fails it.
    ///
    /// The QRInfo's tip diff must end at the requested block: the active set is
    /// taken from the list at the tip.
    ///
    /// A QRInfo that fails, or whose feed is dropped part way as an aborted
    /// task drops it, leaves the engine as it was: its retry starts from the
    /// same lists, and no later message builds on lists of a QRInfo that was
    /// not taken, and so never stored for the next start.
    pub async fn feed_qr_info(
        &mut self,
        qr_info: QRInfo,
    ) -> Result<QRInfoFeedResult, FeedError<QuorumValidationError>> {
        let rollback = QRInfoRollback::new(self);
        let result = rollback.engine.apply_qr_info(qr_info).await;
        if result.is_ok() {
            rollback.keep();
        }
        result
    }

    async fn apply_qr_info(
        &mut self,
        qr_info: QRInfo,
    ) -> Result<QRInfoFeedResult, FeedError<QuorumValidationError>> {
        let QRInfo {
            quorum_snapshot_at_h_minus_c,
            quorum_snapshot_at_h_minus_2c,
            quorum_snapshot_at_h_minus_3c,
            mn_list_diff_tip,
            mn_list_diff_h,
            mn_list_diff_at_h_minus_c,
            mn_list_diff_at_h_minus_2c,
            mn_list_diff_at_h_minus_3c,
            quorum_snapshot_and_mn_list_diff_at_h_minus_4c,
            last_commitment_per_index,
            quorum_snapshot_list,
            mn_list_diff_list,
        } = qr_info;

        // Core sends a snapshot with every diff of the list. Pairing them with
        // `zip` would drop a diff without one unnoticed.
        if let Some(unpaired) = mn_list_diff_list.get(quorum_snapshot_list.len()) {
            return Err(
                QuorumValidationError::RequiredSnapshotNotPresent(unpaired.block_hash).into()
            );
        }

        let can_verify_previous = quorum_snapshot_and_mn_list_diff_at_h_minus_4c.is_some();
        let h_block_hash = mn_list_diff_h.block_hash;
        let rotation_quorum_type = self.rotation_quorum_type(&last_commitment_per_index);
        let rotated_quorum_count = last_commitment_per_index.len();

        let mut snapshots = BTreeMap::new();
        for (snapshot, diff) in quorum_snapshot_list
            .into_iter()
            .zip(mn_list_diff_list)
            .chain(quorum_snapshot_and_mn_list_diff_at_h_minus_4c)
            .chain([
                (quorum_snapshot_at_h_minus_3c, mn_list_diff_at_h_minus_3c),
                (quorum_snapshot_at_h_minus_2c, mn_list_diff_at_h_minus_2c),
                (quorum_snapshot_at_h_minus_c, mn_list_diff_at_h_minus_c),
            ])
        {
            snapshots.insert(diff.block_hash, snapshot);
            self.apply_and_prune(diff).await?;
        }
        self.apply_and_prune(mn_list_diff_h).await?;
        let tip_block_hash = mn_list_diff_tip.block_hash;
        self.apply_and_prune(mn_list_diff_tip).await?;
        let listed_last_commitment_per_index =
            self.active_set_from_tip_list(last_commitment_per_index, tip_block_hash)?;

        // Only the h-4c share brings the oldest quarters of the list at h.
        if can_verify_previous {
            if let Some(h_height) = self.height_of(&h_block_hash).await? {
                self.validate_and_store_previous_cycle_quorums(h_height, &snapshots).await?;
            }
        }

        let mut qualified_last_commitment_per_index =
            Vec::with_capacity(listed_last_commitment_per_index.len());
        for mut listed in listed_last_commitment_per_index {
            if let Some(stored) = self.known_qualified_quorum_entry(&listed) {
                qualified_last_commitment_per_index.push(stored);
                continue;
            }
            listed.verifying_chain_lock_signature = self.quarter_sigs(&listed.quorum_entry).await?;
            qualified_last_commitment_per_index.push(listed);
        }

        let cycle =
            self.active_set_cycle(qualified_last_commitment_per_index.iter().collect()).await?;
        let cycle_key = cycle.map(|(key, _)| key);
        if cycle_key.is_none() && rotated_quorum_count > 0 {
            tracing::warn!(
                "None of the {} rotated quorums served resolves a cycle base, so the cycle cannot be stored under any key",
                rotated_quorum_count
            );
        }

        let statuses: Vec<_> = {
            let by_hash = self
                .rotated_quorum_statuses(
                    &qualified_last_commitment_per_index.iter().collect::<Vec<_>>(),
                    &snapshots,
                )
                .await;
            qualified_last_commitment_per_index
                .iter()
                .map(|quorum| {
                    by_hash.get(&quorum.quorum_entry.quorum_hash).cloned().unwrap_or_default()
                })
                .collect()
        };
        if let Some(LLMQEntryVerificationStatus::Invalid(e)) =
            statuses.iter().find(|status| matches!(status, LLMQEntryVerificationStatus::Invalid(_)))
        {
            return Err(e.clone().into());
        }

        for (quorum, status) in qualified_last_commitment_per_index.iter().zip(&statuses) {
            let (llmq_type, quorum_hash) =
                (quorum.quorum_entry.llmq_type, quorum.quorum_entry.quorum_hash);
            // A skip means this QRInfo lacked an input, not that an earlier check was wrong.
            if matches!(status, LLMQEntryVerificationStatus::Skipped(_))
                && self.quorum_status(llmq_type, quorum_hash)
                    == LLMQEntryVerificationStatus::Verified
            {
                continue;
            }
            self.set_quorum_status(llmq_type, quorum_hash, status.clone());
        }
        let fully_verified_count = statuses
            .iter()
            .filter(|status| **status == LLMQEntryVerificationStatus::Verified)
            .count();
        let stored_cycle_height = match cycle_key {
            Some(key) => {
                self.store_cycle_if_fully_verified(
                    key,
                    qualified_last_commitment_per_index,
                    rotation_quorum_type,
                )
                .await?
            }
            None => None,
        };

        let complete_cycle_height =
            cycle.filter(|(key, _)| self.is_cycle_fully_verified(key)).map(|(_, height)| height);
        self.verify_listed_quorums().await;
        Ok(QRInfoFeedResult {
            rotated_quorum_count,
            expected_rotated_quorum_count: rotation_quorum_type.active_quorum_count() as usize,
            fully_verified_count,
            stored_cycle_height,
            complete_cycle_height,
        })
    }

    /// Applies a diff, then verifies the non-rotating quorums of every list: the
    /// diff may have brought one, or the work-block list one needs.
    pub async fn apply_diff(
        &mut self,
        masternode_list_diff: MnListDiff,
    ) -> Result<(), FeedError<SmlError>> {
        self.apply_and_prune(masternode_list_diff).await?;
        self.verify_listed_quorums().await;
        Ok(())
    }

    /// A diff on the newest list moves the tip and prunes, see
    /// [`Self::prune_after_extending`]. Others may share an older base.
    async fn apply_and_prune(
        &mut self,
        masternode_list_diff: MnListDiff,
    ) -> Result<(), FeedError<SmlError>> {
        let extended_tip = self
            .latest_masternode_list()
            .filter(|list| list.block_hash == masternode_list_diff.base_block_hash)
            .map(|list| list.known_height);
        self.apply_diff_to_base(masternode_list_diff).await?;
        if let Some(base) = extended_tip {
            self.prune_after_extending(base).await;
        }
        Ok(())
    }

    async fn apply_diff_to_base(
        &mut self,
        masternode_list_diff: MnListDiff,
    ) -> Result<(), FeedError<SmlError>> {
        let block_hash = masternode_list_diff.block_hash;
        let base_block_hash = masternode_list_diff.base_block_hash;
        let base_height = self.required_height_of(&base_block_hash).await?;
        let diff_end_height = self.required_height_of(&block_hash).await?;
        // Recorded only with the list, so once its coinbase is proven.
        let chain_lock = (
            block_hash,
            valid_coinbase_chain_lock(&masternode_list_diff.coinbase_tx, diff_end_height),
        );

        let coinbase_tx = match &self.validator {
            Some(validator) => {
                validator.validate_coinbase_proof(&masternode_list_diff, diff_end_height).await?;
                Some(masternode_list_diff.coinbase_tx.clone())
            }
            None => None,
        };

        let masternode_list = if base_height == 0 {
            MasternodeList::from_diff(masternode_list_diff, diff_end_height, self.network)?
        } else {
            let Some(base_masternode_list) = self.masternode_lists.get(&base_height) else {
                return Err(SmlError::MissingStartMasternodeList(base_block_hash).into());
            };
            base_masternode_list.apply_diff(masternode_list_diff, diff_end_height, self.network)?
        };

        if let (Some(validator), Some(coinbase_tx)) = (&self.validator, &coinbase_tx) {
            validator.validate_coinbase_roots(&masternode_list, coinbase_tx)?;
        }

        self.masternode_lists.insert(diff_end_height, masternode_list);
        self.coinbase_chain_locks.insert(diff_end_height, chain_lock);
        self.observe_coinbase_if_higher(coinbase_tx);
        Ok(())
    }

    fn observe_coinbase_if_higher(&mut self, coinbase_tx: Option<Transaction>) {
        let Some(payload) = coinbase_tx.as_ref().and_then(CoinbasePayload::from_coinbase_tx) else {
            return;
        };

        if self.latest_coinbase.as_ref().is_some_and(|latest| latest.height > payload.height) {
            return;
        }

        self.latest_coinbase = Some(payload);
    }

    /// Verifies the unverified non-rotating quorums of every list against their
    /// work-block lists (DIP-6). A lookup serves quorums from any list, not only
    /// the newest. Rotated ones are verified per QRInfo.
    async fn verify_listed_quorums(&mut self) {
        let mut seen = BTreeSet::new();
        let mut changes = Vec::new();
        for list in self.masternode_lists.values() {
            for (quorum_type, quorums) in list.quorums.iter() {
                if quorum_type.is_rotating_quorum_type() {
                    continue;
                }
                for (quorum_hash, quorum) in quorums {
                    let current = self.quorum_status(*quorum_type, *quorum_hash);
                    if current == LLMQEntryVerificationStatus::Verified
                        || !seen.insert((*quorum_type, *quorum_hash))
                    {
                        continue;
                    }
                    let status = match self.validate_quorum(quorum).await {
                        Ok(()) => LLMQEntryVerificationStatus::Verified,
                        Err(e) => e.into(),
                    };
                    // A pruned work-block list or an unreadable header says nothing new
                    // about an `Invalid` quorum.
                    let loses_invalid = matches!(
                        (&current, &status),
                        (
                            LLMQEntryVerificationStatus::Invalid(_),
                            LLMQEntryVerificationStatus::Skipped(
                                LLMQEntryVerificationSkipStatus::MissedList(_)
                                    | LLMQEntryVerificationSkipStatus::UnknownBlock(_)
                            )
                        )
                    );
                    if status != current && !loses_invalid {
                        changes.push((*quorum_type, *quorum_hash, status));
                    }
                }
            }
        }
        for (quorum_type, quorum_hash, status) in changes {
            self.set_quorum_status(quorum_type, quorum_hash, status);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::HashMap;

    use super::*;
    use crate::test_utils::MockHeaderStorage;
    use dashcore::bls_sig_utils::BLSPublicKey;
    use dashcore::consensus::deserialize;
    use dashcore::hash_types::QuorumVVecHash;
    use dashcore::sml::masternode_list_entry::qualified_masternode_list_entry::QualifiedMasternodeListEntry;
    use dashcore::{InstantLock, ProTxHash};

    pub(crate) type TestEngine = MasternodeListEngine<MockHeaderStorage>;

    type MasternodeChange = (ProTxHash, Option<Arc<QualifiedMasternodeListEntry>>);
    type QuorumChange = (LLMQType, QuorumHash, Option<Arc<QualifiedQuorumEntry>>);

    /// The block container the engine kept before it read the header chain,
    /// as `block_container_*.dat` fixtures hold it.
    #[derive(bincode::Decode)]
    enum BlockContainer {
        BTreeMapContainer {
            block_hashes: BTreeMap<CoreBlockHeight, BlockHash>,
            _block_heights: BTreeMap<BlockHash, CoreBlockHeight>,
        },
    }

    /// Heights, lists, rotated cycles and quorum statuses of `masternode_lists_2243493.bin`.
    type MainnetFixture = (
        BTreeMap<CoreBlockHeight, BlockHash>,
        BTreeMap<CoreBlockHeight, MasternodeList>,
        BTreeMap<BlockHash, BTreeMap<u16, QualifiedQuorumEntry>>,
        QuorumStatuses,
    );

    fn decode<T: bincode::Decode<()>>(bytes: &[u8]) -> T {
        bincode::decode_from_slice(bytes, bincode::config::standard()).expect("decodes").0
    }

    fn heights_of(container: BlockContainer) -> HashMap<BlockHash, CoreBlockHeight> {
        let BlockContainer::BTreeMapContainer {
            block_hashes,
            ..
        } = container;
        block_hashes.into_iter().map(|(height, block_hash)| (block_hash, height)).collect()
    }

    /// An IS lock of the mainnet fixture's cycle, signed by its quorum at index 23.
    pub(crate) fn mainnet_fixture_is_lock() -> InstantLock {
        deserialize(&hex_conservative::decode_to_vec("01018d53e7997ead57409750942af0d5e0aafc06f852a9a52308f4781b6a8220298f00000000c6f9d8c63dd15937ea70aaddb7890daad42c91bf6818e2bf76d183d6f2d9215b4b5f84978fad9dde7ab52bdcc0674be891e9029cc1ef0cb01200000000000000a27c98836c4c04653ab81eb4e07ddfc2c8c2c1036b75247969c05a4f25451cd78913a971f1899d9f2bddec9cf8e0104004f72f20c2856453e5aa3bcd2a8200670ec28feda38f67cc400fc72ef1966956656ec0765478c9d16e9a9e470c07f9ed").unwrap()).unwrap()
    }

    /// A commitment with one signer and zeroed keys and signatures.
    pub(crate) fn quorum_entry(
        llmq_type: LLMQType,
        quorum_hash: QuorumHash,
        quorum_index: Option<i16>,
    ) -> QuorumEntry {
        QuorumEntry {
            version: 2,
            llmq_type,
            quorum_hash,
            quorum_index,
            signers: vec![true],
            valid_members: vec![true],
            quorum_public_key: BLSPublicKey::from([0; 48]),
            quorum_vvec_hash: QuorumVVecHash::all_zeros(),
            threshold_sig: BLSSignature::from([0; 96]),
            all_commitment_aggregated_signature: BLSSignature::from([0; 96]),
        }
    }

    /// Returns every masternode list diff a QRInfo carries.
    pub(super) fn qr_info_diffs(qr_info: &mut QRInfo) -> Vec<&mut MnListDiff> {
        let QRInfo {
            mn_list_diff_tip,
            mn_list_diff_h,
            mn_list_diff_at_h_minus_c,
            mn_list_diff_at_h_minus_2c,
            mn_list_diff_at_h_minus_3c,
            quorum_snapshot_and_mn_list_diff_at_h_minus_4c,
            mn_list_diff_list,
            ..
        } = qr_info;
        let mut diffs = vec![
            mn_list_diff_tip,
            mn_list_diff_h,
            mn_list_diff_at_h_minus_c,
            mn_list_diff_at_h_minus_2c,
            mn_list_diff_at_h_minus_3c,
        ];
        diffs.extend(quorum_snapshot_and_mn_list_diff_at_h_minus_4c.as_mut().map(|(_, diff)| diff));
        diffs.extend(mn_list_diff_list.iter_mut());
        diffs
    }

    /// The block heights of a `block_container_*.dat` fixture.
    pub(crate) fn fixture_heights(bytes: &[u8]) -> HashMap<BlockHash, CoreBlockHeight> {
        heights_of(decode(bytes))
    }

    impl TestEngine {
        /// An empty engine with an empty header chain.
        pub(crate) fn empty(network: Network) -> Self {
            Self::knowing(network, HashMap::new())
        }

        /// An empty engine whose header chain holds exactly `heights`.
        pub(crate) fn knowing(
            network: Network,
            heights: HashMap<BlockHash, CoreBlockHeight>,
        ) -> Self {
            Self::new_without_validation(
                network,
                Arc::new(RwLock::new(MockHeaderStorage::new(heights))),
            )
        }

        pub(crate) fn headers(&self) -> Arc<RwLock<MockHeaderStorage>> {
            self.headers.clone()
        }

        /// Stands in for the headers a fixture lacks.
        pub(crate) fn feed_merkle_roots<'a>(
            &mut self,
            diffs: impl IntoIterator<Item = &'a MnListDiff>,
        ) {
            let mut headers = self.headers.try_write().expect("unlocked");
            for diff in diffs {
                let merkle_root = diff.coinbase_merkle_root().expect("proves its coinbase");
                headers.merkle_roots.insert(diff.block_hash, merkle_root);
            }
        }

        pub(crate) fn feed_block_height(&mut self, height: CoreBlockHeight, block_hash: BlockHash) {
            self.headers.try_write().expect("unlocked").heights.insert(block_hash, height);
        }

        pub(crate) fn forget_block(&mut self, block_hash: &BlockHash) {
            self.headers.try_write().expect("unlocked").heights.remove(block_hash);
        }

        pub(crate) fn block_height(&self, block_hash: &BlockHash) -> Option<CoreBlockHeight> {
            self.headers.try_read().expect("unlocked").heights.get(block_hash).copied()
        }

        pub(crate) fn block_hash_at(&self, height: CoreBlockHeight) -> Option<BlockHash> {
            let headers = self.headers.try_read().expect("unlocked");
            headers.heights.iter().find(|(_, h)| **h == height).map(|(block_hash, _)| *block_hash)
        }

        /// Verifies `chain_lock` as the ChainLock manager does.
        pub(crate) fn verify_chain_lock(
            &self,
            chain_lock: &dashcore::ChainLock,
        ) -> crate::error::ValidationResult<()> {
            use crate::validation::{ChainLockValidator, Validator};
            use dashcore::sml::llmq_type::network::NetworkLLMQExt;

            let (before, after) = self.masternode_lists_around_height(chain_lock.signing_height());
            ChainLockValidator::new(
                self.network.chain_locks_type(),
                before,
                after,
                &self.quorum_statuses,
            )
            .validate(chain_lock)
        }

        /// Returns a cold-start engine and the mainnet QRInfo at height 2518986.
        /// The active set includes a verified quorum from the previous cycle.
        pub(crate) fn mainnet_qr_info_fixture() -> (Self, QRInfo) {
            let heights = fixture_heights(include_bytes!(
                "../../dash/tests/data/test_DML_diffs/block_container_2518986.dat"
            ));
            let mut engine =
                Self::new(Network::Mainnet, Arc::new(RwLock::new(MockHeaderStorage::new(heights))));
            let mut qr_info: QRInfo =
                decode(include_bytes!("../../dash/tests/data/test_DML_diffs/qrinfo_2518986.dat"));
            engine.feed_merkle_roots(qr_info_diffs(&mut qr_info).into_iter().map(|diff| &*diff));
            (engine, qr_info)
        }

        /// A mainnet engine with 29 lists up to 2243493 holding only their
        /// ChainLock quorums, and the rotation cycle of that tip.
        pub(crate) fn mainnet_fixture() -> Self {
            let (block_hashes, masternode_lists, rotated_quorums_per_cycle, quorum_statuses): MainnetFixture =
                decode(include_bytes!(
                    "../../dash/tests/data/test_DML_diffs/masternode_lists_2243493.bin"
                ));
            let heights = block_hashes.into_iter().map(|(height, hash)| (hash, height)).collect();
            let mut engine = Self::knowing(Network::Mainnet, heights);
            engine.masternode_lists = masternode_lists;
            engine.rotated_quorums_per_cycle = rotated_quorums_per_cycle;
            engine.quorum_statuses = quorum_statuses;
            engine
        }

        /// A mainnet engine holding an empty list at each of `heights`.
        pub(crate) fn dummy_with_lists(heights: &[CoreBlockHeight]) -> Self {
            let mut engine = Self::empty(Network::Mainnet);
            for &height in heights {
                engine.feed_block_height(height, BlockHash::dummy(height));
                engine
                    .masternode_lists
                    .insert(height, MasternodeList::empty(BlockHash::dummy(height), height));
            }
            engine
        }

        /// A mainnet engine following the tip for `lists` blocks from 2227096,
        /// holding a list per block. Each block takes its share of the
        /// masternode and quorum changes between the 2227096 and 2241332
        /// fixture lists at their average rate per block, and shares the rest
        /// of the previous list as `MasternodeList::apply_diff` does. New
        /// quorums arrive verified. `churn` multiplies the rates, replaying the
        /// changes as fresh entries once they run out.
        pub(crate) fn mainnet_list_chain(lists: usize, churn: usize) -> Self {
            const BASE_HEIGHT: CoreBlockHeight = 2_227_096;
            const END_HEIGHT: CoreBlockHeight = 2_241_332;

            let base_diff: MnListDiff = deserialize(include_bytes!(
                "../../dash/tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin"
            ))
            .expect("base diff");
            let diff: MnListDiff = deserialize(include_bytes!(
                "../../dash/tests/data/test_DML_diffs/mn_list_diff_2227096_2241332.bin"
            ))
            .expect("diff");
            let base =
                MasternodeList::from_diff(base_diff, BASE_HEIGHT, Network::Mainnet).expect("base");
            let end = base.apply_diff(diff, END_HEIGHT, Network::Mainnet).expect("end");

            let mut masternode_changes: Vec<MasternodeChange> = base
                .masternodes
                .keys()
                .filter(|key| !end.masternodes.contains_key(*key))
                .map(|key| (*key, None))
                .collect();
            masternode_changes.extend(
                end.masternodes
                    .iter()
                    .filter(|(key, entry)| base.masternodes.get(*key) != Some(*entry))
                    .map(|(key, entry)| (*key, Some(Arc::clone(entry)))),
            );
            let mut quorum_changes: Vec<QuorumChange> = Vec::new();
            for (llmq_type, quorums) in base.quorums.iter() {
                for quorum_hash in quorums.keys() {
                    if end.quorums.get(llmq_type).is_none_or(|end| !end.contains_key(quorum_hash)) {
                        quorum_changes.push((*llmq_type, *quorum_hash, None));
                    }
                }
            }
            for (llmq_type, quorums) in end.quorums.iter() {
                for (quorum_hash, quorum) in quorums {
                    if base
                        .quorums
                        .get(llmq_type)
                        .is_none_or(|base| !base.contains_key(quorum_hash))
                    {
                        let quorum = QualifiedQuorumEntry::clone(quorum);
                        quorum_changes.push((*llmq_type, *quorum_hash, Some(Arc::new(quorum))));
                    }
                }
            }

            let blocks = (END_HEIGHT - BASE_HEIGHT) as usize;
            let mut engine = Self::empty(Network::Mainnet);
            let mut list = base;
            for block in 0..lists {
                let height = BASE_HEIGHT + block as CoreBlockHeight;
                let share = |changes: usize| {
                    (block * changes * churn / blocks)..((block + 1) * changes * churn / blocks)
                };
                let masternodes: Vec<_> = share(masternode_changes.len())
                    .map(|index| &masternode_changes[index % masternode_changes.len()])
                    .collect();
                if !masternodes.is_empty() {
                    let map = Arc::make_mut(&mut list.masternodes);
                    for (key, entry) in masternodes {
                        match entry {
                            Some(entry) => map
                                .insert(*key, Arc::new(QualifiedMasternodeListEntry::clone(entry))),
                            None => map.remove(key),
                        };
                    }
                }
                let quorums: Vec<_> = share(quorum_changes.len())
                    .map(|index| &quorum_changes[index % quorum_changes.len()])
                    .collect();
                if !quorums.is_empty() {
                    let map = Arc::make_mut(&mut list.quorums);
                    for (llmq_type, quorum_hash, quorum) in quorums {
                        match quorum {
                            Some(quorum) => {
                                map.entry(*llmq_type).or_default().insert(
                                    *quorum_hash,
                                    Arc::new(QualifiedQuorumEntry::clone(quorum)),
                                );
                            }
                            None => {
                                if let Some(by_hash) = map.get_mut(llmq_type) {
                                    by_hash.remove(quorum_hash);
                                }
                            }
                        }
                    }
                }
                list.block_hash = BlockHash::dummy(height);
                list.known_height = height;
                engine.feed_block_height(height, list.block_hash);
                engine.masternode_lists.insert(height, list.clone());
            }
            for (llmq_type, quorum_hash, quorum) in &quorum_changes {
                if quorum.is_some() {
                    engine.set_quorum_status(
                        *llmq_type,
                        *quorum_hash,
                        LLMQEntryVerificationStatus::Verified,
                    );
                }
            }
            engine
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{
        fixture_heights, mainnet_fixture_is_lock, qr_info_diffs, quorum_entry, TestEngine,
    };
    use super::{build_cycle_quorum_map, fills_every_slot, valid_coinbase_chain_lock};
    use super::{FeedError, MasternodeListEngine, QRInfoFeedResult};
    use crate::error::{StorageError, StorageResult, ValidationError};
    use crate::storage::{BlockHeaderStorage, BlockHeaderTip};
    use crate::test_utils::MockHeaderStorage;
    use crate::types::HashedBlockHeader;
    use crate::validation::{InstantLockValidator, MasternodeListValidator, Validator};
    use bincode::{config, decode_from_slice, Decode};
    use dashcore::bls_sig_utils::{BLSPublicKey, BLSSignature};
    use dashcore::consensus::deserialize;
    use dashcore::hash_types::QuorumVVecHash;
    use dashcore::network::message_qrinfo::QRInfo;
    use dashcore::network::message_sml::{MnListDiff, QuorumCLSigObject};
    use dashcore::prelude::CoreBlockHeight;
    use dashcore::sml::error::SmlError;
    use dashcore::sml::llmq_entry_verification::{
        LLMQEntryVerificationSkipStatus, LLMQEntryVerificationStatus,
    };
    use dashcore::sml::llmq_type::devnet_isd_type_override;
    use dashcore::sml::llmq_type::network::NetworkLLMQExt;
    use dashcore::sml::llmq_type::{LLMQType, QUORUM_MEMBER_LIST_OFFSET};
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::sml::masternode_list_entry::MasternodeListEntry;
    use dashcore::sml::quorum_entry::qualified_quorum_entry::{
        QualifiedQuorumEntry, VerifyingChainLockSignaturesType,
    };
    use dashcore::sml::quorum_validation_error::QuorumValidationError;
    use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
    use dashcore::transaction::special_transaction::quorum_commitment::QuorumEntry;
    use dashcore::transaction::special_transaction::TransactionPayload;
    use dashcore::{BlockHash, Network, QuorumHash, Transaction};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use test_case::test_case;
    use tokio::sync::RwLock;

    /// Feeds the merkle roots of every diff `qr_info` carries and returns `qr_info`.
    fn feed_qr_info_merkle_roots(engine: &mut TestEngine, mut qr_info: QRInfo) -> QRInfo {
        engine.feed_merkle_roots(qr_info_diffs(&mut qr_info).into_iter().map(|diff| &*diff));
        qr_info
    }

    fn make_qualified_quorum_entry(
        llmq_type: LLMQType,
        quorum_index: Option<i16>,
    ) -> QualifiedQuorumEntry {
        quorum_entry(llmq_type, QuorumHash::all_zeros(), quorum_index).into()
    }

    fn engine_knowing_blocks(blocks: &[(CoreBlockHeight, BlockHash)]) -> TestEngine {
        TestEngine::knowing(
            Network::Mainnet,
            blocks.iter().map(|(height, block_hash)| (*block_hash, *height)).collect(),
        )
    }

    /// Which rotation type an active set is keyed by decides which quorum
    /// indices exist at all, so a wrong one rejects genuine commitments. It
    /// comes from configuration wherever the deployment fixes it, and only a
    /// devnet that was never told its type reads it off the commitments.
    #[test]
    fn rotation_quorum_type_reads_the_served_type_only_on_an_unconfigured_devnet() {
        let served =
            [quorum_entry(LLMQType::LlmqtypeTestDIP0024, QuorumHash::all_zeros(), Some(0))];
        let non_rotating =
            [quorum_entry(LLMQType::Llmqtype50_60, QuorumHash::all_zeros(), Some(0))];

        for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            let engine = TestEngine::empty(network);
            assert_eq!(
                engine.rotation_quorum_type(&served),
                network.isd_llmq_type(),
                "a network with a deployed type must ignore what a peer serves"
            );
        }

        // The devnet override is a process-wide `OnceLock` another test in
        // this binary may have set, so the expectation follows it.
        let engine = TestEngine::empty(Network::Devnet);
        assert_eq!(
            engine.rotation_quorum_type(&served),
            devnet_isd_type_override().unwrap_or(LLMQType::LlmqtypeTestDIP0024)
        );
        assert_eq!(
            engine.rotation_quorum_type(&non_rotating),
            Network::Devnet.isd_llmq_type(),
            "only a rotating type may be adopted from the wire"
        );
    }

    #[test]
    fn build_cycle_quorum_map_edge_cases() {
        let ty = LLMQType::LlmqtypeTest;
        assert_eq!(ty.active_quorum_count(), 2, "test assumes active_quorum_count == 2");

        // Valid: two quorums with distinct indices
        let quorums = vec![
            make_qualified_quorum_entry(ty, Some(0)),
            make_qualified_quorum_entry(ty, Some(1)),
        ];
        let map = build_cycle_quorum_map(quorums, ty).expect("valid quorums should succeed");
        assert_eq!(map.len(), 2);
        assert!(map.contains_key(&0) && map.contains_key(&1));

        // Missing index is rejected
        let quorums =
            vec![make_qualified_quorum_entry(ty, Some(0)), make_qualified_quorum_entry(ty, None)];
        let err = build_cycle_quorum_map(quorums, ty).expect_err("missing index should fail");
        assert!(matches!(err, QuorumValidationError::RequiredQuorumIndexNotPresent(_)));

        // Negative index is rejected
        let quorums = vec![
            make_qualified_quorum_entry(ty, Some(0)),
            make_qualified_quorum_entry(ty, Some(-1)),
        ];
        let err = build_cycle_quorum_map(quorums, ty).expect_err("negative index should fail");
        assert!(matches!(
            err,
            QuorumValidationError::InvalidQuorumIndex {
                index: -1,
                ..
            }
        ));

        // Duplicate index is rejected
        let quorums = vec![
            make_qualified_quorum_entry(ty, Some(0)),
            make_qualified_quorum_entry(ty, Some(0)),
        ];
        let err = build_cycle_quorum_map(quorums, ty).expect_err("duplicate index should fail");
        assert!(matches!(err, QuorumValidationError::CorruptedCodeExecution(_)));

        // A partial set is allowed: unvalidatable quorums stay out of the
        // cycle map and IS locks selecting their index fail individually.
        let quorums = vec![make_qualified_quorum_entry(ty, Some(0))];
        let map = build_cycle_quorum_map(quorums, ty).expect("partial set should succeed");
        assert_eq!(map.len(), 1);
        assert!(map.contains_key(&0));

        // An index at or above the active quorum count is rejected
        let quorums = vec![make_qualified_quorum_entry(ty, Some(2))];
        let err = build_cycle_quorum_map(quorums, ty).expect_err("out-of-range index should fail");
        assert!(matches!(
            err,
            QuorumValidationError::InvalidQuorumIndex {
                index: 2,
                ..
            }
        ));
    }

    /// The cycle key of the active set a QRInfo serves.
    async fn served_cycle_key(engine: &TestEngine, qr_info: &QRInfo) -> BlockHash {
        let entries: Vec<QualifiedQuorumEntry> =
            qr_info.last_commitment_per_index.iter().cloned().map(Into::into).collect();
        engine
            .active_set_cycle(entries.iter().collect())
            .await
            .expect("the headers read")
            .expect("fixture must resolve the cycle key of its active set")
            .0
    }

    fn decode_fixture<T: Decode<()>>(bytes: &[u8]) -> T {
        decode_from_slice(bytes, config::standard()).expect("expected to decode").0
    }

    async fn load_qrinfo_2240504_fixture() -> (TestEngine, QRInfo) {
        load_qrinfo_2240504_fixture_with(|_| {}).await
    }

    /// The 2240504 fixture's diffs before the loader applies them, by base and
    /// end height.
    type FixtureDiffs = BTreeMap<(CoreBlockHeight, CoreBlockHeight), MnListDiff>;

    /// [`load_qrinfo_2240504_fixture`] with `edit` applied to the diffs it
    /// loads before they are applied, and so before their quorums verify.
    async fn load_qrinfo_2240504_fixture_with(
        edit: impl FnOnce(&mut FixtureDiffs),
    ) -> (TestEngine, QRInfo) {
        let mut engine = TestEngine::knowing(
            Network::Mainnet,
            fixture_heights(include_bytes!(
                "../../dash/tests/data/test_DML_diffs/block_container_2240504.dat"
            )),
        );
        let diff: MnListDiff = deserialize(include_bytes!(
            "../../dash/tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin"
        ))
        .expect("expected to deserialize");
        engine.masternode_lists.insert(
            2227096,
            MasternodeList::from_diff(diff, 2227096, Network::Mainnet).expect("first list"),
        );

        let mut mn_list_diffs = fixture_diffs();
        let qr_info: QRInfo = decode_fixture(include_bytes!(
            "../../dash/tests/data/test_DML_diffs/qrinfo_2240504.dat"
        ));
        edit(&mut mn_list_diffs);

        for ((base_height, height), diff) in mn_list_diffs {
            engine.feed_block_height(base_height, diff.base_block_hash);
            engine.feed_block_height(height, diff.block_hash);
            engine.apply_diff(diff).await.expect("expected to apply diff");
        }

        (engine, qr_info)
    }

    /// Captured 2026-08-09 from a fresh mainnet sync at tip 2518986 (cycle
    /// boundary 2518848). The active rotation set at that state carried a
    /// quorum whose latest commitment came from an older cycle, so the
    /// per-quorum quarter signatures differ within one QRInfo batch. The
    /// engine state mirrors production cold start: empty masternode lists
    /// over the captured header heights.
    fn load_qrinfo_2518986_fixture() -> (TestEngine, QRInfo) {
        TestEngine::mainnet_qr_info_fixture()
    }

    /// A restart keeps both cycles the QRInfo stored, the previous one without
    /// the straggler it could not verify included.
    #[tokio::test]
    async fn a_snapshot_restores_the_cycles_a_qr_info_stored() {
        let (mut engine, qr_info) = load_qrinfo_2518986_fixture();
        engine.feed_qr_info(qr_info).await.expect("the fixture feeds");
        let cycles = engine.rotated_quorums_per_cycle();
        assert_eq!(cycles.len(), 2);
        assert!(cycles.values().any(|cycle| cycle.len() == 31), "the previous cycle is partial");

        let restored = TestEngine::from_snapshot(
            Network::Mainnet,
            engine.headers(),
            &engine.snapshot().expect("encodes"),
        )
        .expect("decodes");

        assert!(restored.rotated_quorums_per_cycle() == cycles);
    }

    /// A QRInfo the engine refuses leaves it as it was, so a retry against
    /// another peer starts from the same lists, and no later message builds on
    /// lists of a QRInfo that was never stored.
    #[tokio::test]
    async fn a_refused_qr_info_leaves_the_engine_as_it_was() {
        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        assert!(
            !qr_info.mn_list_diff_h.new_quorums.is_empty(),
            "diff h must bring quorums for their signatures to be required"
        );
        qr_info.mn_list_diff_h.quorums_chainlock_signatures.clear();
        let coinbase = CoinbasePayload::dummy(1);
        engine.latest_coinbase = Some(coinbase.clone());
        let lists = engine.masternode_lists.clone();
        let cycles = engine.rotated_quorums_per_cycle.clone();
        let chain_locks = engine.coinbase_chain_locks.clone();
        let statuses = engine.quorum_statuses.clone();

        let result = engine.feed_qr_info(qr_info).await;

        assert!(
            matches!(
                result,
                Err(FeedError::Refused(QuorumValidationError::SMLError(
                    SmlError::IncompleteSignatureSet
                )))
            ),
            "diff h must be refused, got {result:?}"
        );
        assert!(
            engine.masternode_lists == lists,
            "a refused QRInfo must leave the lists as they were"
        );
        assert!(engine.rotated_quorums_per_cycle == cycles, "and the stored cycles");
        assert_eq!(engine.coinbase_chain_locks, chain_locks, "and the coinbase ChainLocks");
        assert_eq!(engine.quorum_statuses, statuses, "and the quorum statuses");
        assert_eq!(engine.latest_coinbase, Some(coinbase), "and the coinbase");
    }

    #[test]
    fn a_lower_diff_leaves_the_newer_coinbase() {
        let mut engine = TestEngine::empty(Network::Mainnet);
        let coinbase = |height| {
            Some(Transaction {
                version: 3,
                lock_time: 0,
                input: Vec::new(),
                output: Vec::new(),
                special_transaction_payload: Some(TransactionPayload::CoinbasePayloadType(
                    CoinbasePayload::dummy(height),
                )),
            })
        };

        engine.observe_coinbase_if_higher(coinbase(20));
        engine.observe_coinbase_if_higher(coinbase(10));
        assert_eq!(engine.latest_coinbase, Some(CoinbasePayload::dummy(20)));

        engine.observe_coinbase_if_higher(coinbase(30));
        assert_eq!(engine.latest_coinbase, Some(CoinbasePayload::dummy(30)));

        engine.observe_coinbase_if_higher(coinbase(40).map(|tx| tx.with_newer_coinbase_payload()));
        let latest = engine.latest_coinbase.as_ref().expect("a coinbase");
        assert_eq!((latest.height, latest.version), (40, 5));
    }

    /// Core sends a snapshot for every diff of `mn_list_diff_list`. A diff
    /// without one fails the QRInfo instead of being skipped unnoticed.
    #[tokio::test]
    async fn a_qr_info_with_a_diff_but_no_snapshot_for_it_is_refused() {
        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        assert_eq!(qr_info.quorum_snapshot_list.len(), qr_info.mn_list_diff_list.len());
        let unpaired = MnListDiff {
            block_hash: BlockHash::dummy(1),
            ..qr_info.mn_list_diff_at_h_minus_3c.clone()
        };
        qr_info.mn_list_diff_list.push(unpaired);

        let result = engine.feed_qr_info(qr_info).await;

        assert!(
            matches!(
                result,
                Err(FeedError::Refused(QuorumValidationError::RequiredSnapshotNotPresent(block_hash)))
                    if block_hash == BlockHash::dummy(1)
            ),
            "got {result:?}"
        );
    }

    #[test_case(true; "matching its commitments")]
    #[test_case(false; "off its masternode list root")]
    #[tokio::test]
    async fn validate_first_qr_info_on_fresh_engine_with_mixed_cycle_quorums(committed: bool) {
        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        if !committed {
            let tip = &mut qr_info.mn_list_diff_tip;
            tip.new_masternodes.push(MasternodeListEntry::dummy(0x11));
            let tip_hash = tip.block_hash;
            let result = engine.feed_qr_info(qr_info).await;
            assert!(
                matches!(
                    result,
                    Err(FeedError::Refused(QuorumValidationError::SMLError(
                        SmlError::CoinbaseCommitmentMismatch(hash)
                    ))) if hash == tip_hash
                ),
                "got {result:?}"
            );
            return;
        }

        // The fixture's active set mixes cycles: quorum index 0 carries the
        // previous cycle's commitment (its DKG failed in the current cycle),
        // the remaining 31 belong to the current cycle at 2518848. The pin
        // below keeps a fixture swap from silently dropping that property.
        let current_cycle_base = 2518848;
        let mut mixed_cycle_bases = BTreeSet::new();
        for quorum in &qr_info.last_commitment_per_index {
            mixed_cycle_bases
                .extend(engine.rotated_quorum_cycle_base(quorum).await.expect("the headers read"));
        }
        assert!(
            mixed_cycle_bases.len() > 1 && mixed_cycle_bases.contains(&current_cycle_base),
            "fixture must carry a mixed-cycle active set, got cycle bases {:?}",
            mixed_cycle_bases
        );

        let older = qr_info
            .last_commitment_per_index
            .iter()
            .find(|quorum| quorum.quorum_index == Some(0))
            .unwrap()
            .clone();
        let h_block_hash = qr_info.mn_list_diff_h.block_hash;
        let feed_result = engine
            .feed_qr_info(qr_info)
            .await
            .expect("first QRInfo on a fresh engine must feed cleanly");

        let coinbase = engine.latest_coinbase().expect("observes the tip's coinbase");
        assert_eq!((coinbase.height, coinbase.version), (2518986, 3));

        assert_eq!(feed_result.rotated_quorum_count, 32);
        assert_eq!(
            feed_result.fully_verified_count, 32,
            "every active-set entry must verify under its own cycle's quarter signatures"
        );
        assert_eq!(
            feed_result.stored_cycle_height,
            Some(current_cycle_base),
            "the active set must be stored under the current cycle, not the straggler's"
        );

        let cycle_hash =
            engine.block_hash_at(current_cycle_base).expect("expected current cycle hash");
        let stored_cycle = engine
            .rotated_quorums_per_cycle
            .get(&cycle_hash)
            .expect("expected active set stored under the current cycle hash");
        assert!(!stored_cycle.contains_key(&0), "the straggler must not fill the cycle's slot");
        assert_eq!(stored_cycle.len(), 31);
        assert_eq!(feed_result.complete_cycle_height, None);
        for quorum in stored_cycle.values() {
            assert_eq!(
                engine
                    .quorum_status(quorum.quorum_entry.llmq_type, quorum.quorum_entry.quorum_hash),
                LLMQEntryVerificationStatus::Verified
            );
            assert_eq!(
                engine.rotated_quorum_cycle_base(&quorum.quorum_entry).await.unwrap(),
                Some(current_cycle_base),
                "every stored quorum must belong to the cycle"
            );
        }
        assert!(
            !engine.is_cycle_fully_verified(&cycle_hash),
            "a cycle without its own quorum at index 0 must stay open"
        );

        // The previous cycle's active set carries its own straggler at index
        // 20 (from one cycle further back), whose commitment block has no
        // height in the captured chain, so its cycle cannot be derived and it
        // settles as skipped. The verified rest of the set must still be
        // stored so IS locks referencing the previous cycle verify.
        let dkg_interval = engine.network.isd_llmq_type().dkg_interval();
        let previous_cycle_hash = engine
            .block_hash_at(current_cycle_base - dkg_interval)
            .expect("expected previous cycle hash");
        let previous_cycle = engine
            .rotated_quorums_per_cycle
            .get(&previous_cycle_hash)
            .expect("expected the previous cycle's verified subset stored");
        assert_eq!(previous_cycle.len(), 31);
        assert!(!previous_cycle.contains_key(&20), "the unverifiable straggler must be left out");
        assert!(
            previous_cycle.values().all(|q| engine
                .quorum_status(q.quorum_entry.llmq_type, q.quorum_entry.quorum_hash)
                == LLMQEntryVerificationStatus::Verified),
            "every stored previous-cycle quorum must be verified"
        );

        let stored_older = engine
            .rotated_quorums_of_cycle(&previous_cycle_hash)
            .and_then(|cycle| cycle.get(&0))
            .unwrap();
        assert_eq!(stored_older.quorum_entry, older);
        assert_eq!(
            engine.quorum_status(older.llmq_type, older.quorum_hash),
            LLMQEntryVerificationStatus::Verified
        );

        // The current cycle has no quorum of its own at index 0, but it holds the quorum
        // the lock selects, so a lock of it that does not verify is refuted.
        let mut lock = mainnet_fixture_is_lock();
        lock.cyclehash = cycle_hash;
        assert!(matches!(
            InstantLockValidator::new(engine.rotated_quorums_of_cycle(&lock.cyclehash).unwrap())
                .validate(&lock),
            Err(ValidationError::InvalidSignature(_))
        ));

        // The list at h holds the same previous-cycle quorums and must agree
        // with the stored cycle instead of reading them as skipped.
        let h_height = engine
            .height_of(&h_block_hash)
            .await
            .expect("the headers read")
            .expect("expected the height of the h block");
        let h_quorums =
            &engine.masternode_lists[&h_height].quorums[&engine.network.isd_llmq_type()];
        for quorum in previous_cycle.values() {
            let on_h = h_quorums
                .get(&quorum.quorum_entry.quorum_hash)
                .expect("the list at h holds every stored previous-cycle quorum");
            assert_eq!(
                engine.quorum_status(on_h.quorum_entry.llmq_type, on_h.quorum_entry.quorum_hash),
                LLMQEntryVerificationStatus::Verified,
                "quorum {} on the list at h must read as verified",
                quorum.quorum_entry.quorum_hash
            );
        }

        // How many commitments a peer serves is up to the peer. A set one
        // entry short still verifies entry by entry, yet the index it omits
        // stays unproven, so the cycle must not read as fully validated.
        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        qr_info.last_commitment_per_index.pop().expect("fixture must carry commitments");
        let feed_result = engine
            .feed_qr_info(qr_info)
            .await
            .expect("a truncated active set must still feed cleanly");
        assert_eq!(feed_result.rotated_quorum_count, 31);
        assert_eq!(
            feed_result.fully_verified_count, 31,
            "every served entry of the truncated set must still verify"
        );
        assert_eq!(feed_result.expected_rotated_quorum_count, 32);
        assert!(
            !feed_result.all_fully_verified(),
            "a set covering part of the cycle must not read as fully verified"
        );
    }

    /// A rotated active set verifies, and stores the same cycles, whatever `quorumsCLSigs` its
    /// diffs serve.
    #[test_case(true; "zero signatures")]
    #[test_case(false; "signatures moved one group on")]
    #[tokio::test]
    async fn a_rotated_active_set_verifies_whatever_quorums_cl_sigs_serves(zero: bool) {
        let (mut served, qr_info) = load_qrinfo_2518986_fixture();
        served.feed_qr_info(qr_info.clone()).await.expect("the fixture feeds");

        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        let mut signatures: Vec<&mut BLSSignature> = qr_info_diffs(&mut qr_info)
            .into_iter()
            .flat_map(|diff| diff.quorums_chainlock_signatures.iter_mut())
            .map(|group| &mut group.signature)
            .collect();
        let originals: Vec<BLSSignature> = signatures.iter().map(|signature| **signature).collect();
        for (index, signature) in signatures.iter_mut().enumerate() {
            **signature = if zero {
                BLSSignature::from([0; 96])
            } else {
                originals[(index + 1) % originals.len()]
            };
        }

        let feed_result = engine
            .feed_qr_info(qr_info)
            .await
            .expect("quorumsCLSigs must not decide whether the QRInfo feeds");

        assert_eq!(feed_result.fully_verified_count, 32);
        assert_eq!(feed_result.stored_cycle_height, Some(2518848));
        assert!(
            engine.rotated_quorums_per_cycle == served.rotated_quorums_per_cycle,
            "the cycles stored must be those of the QRInfo as served"
        );
        assert!(
            engine.rotated_quorums_per_cycle.values().flat_map(|cycle| cycle.values()).all(
                |quorum| matches!(
                    quorum.verifying_chain_lock_signature,
                    Some(VerifyingChainLockSignaturesType::Rotating(_))
                )
            ),
            "every stored entry carries its quarter ChainLocks"
        );
    }

    /// Feeds `qr_info`, expects it refused with `CommitmentNotInList` for
    /// `quorum_hash` at the QRInfo's tip, and expects the engine as it was.
    async fn assert_refused_as_not_in_list(
        engine: &mut TestEngine,
        qr_info: QRInfo,
        quorum_hash: QuorumHash,
    ) {
        let tip_hash = qr_info.mn_list_diff_tip.block_hash;
        let lists = engine.masternode_lists.clone();
        let cycles = engine.rotated_quorums_per_cycle.clone();
        let chain_locks = engine.coinbase_chain_locks.clone();
        let statuses = engine.quorum_statuses.clone();

        let result = engine.feed_qr_info(qr_info).await;

        assert!(
            matches!(
                result,
                Err(FeedError::Refused(QuorumValidationError::CommitmentNotInList {
                    quorum_hash: refused,
                    block_hash,
                })) if refused == quorum_hash && block_hash == tip_hash
            ),
            "expected {quorum_hash} refused as not in the list at {tip_hash}, got {result:?}"
        );
        assert!(engine.masternode_lists == lists, "a refused QRInfo leaves the lists as they were");
        assert!(engine.rotated_quorums_per_cycle == cycles, "and the stored cycles");
        assert_eq!(engine.coinbase_chain_locks, chain_locks, "and the coinbase ChainLocks");
        assert_eq!(engine.quorum_statuses, statuses, "and the quorum statuses");
    }

    /// The current-cycle quorum index the 2518986 fixture's tests alter. Index
    /// 0's commitment is from the previous cycle.
    const ALTERED_INDEX: usize = 1;

    /// A mined commitment the list at the QRInfo's tip does not hold is refused, though it
    /// verifies on its own. The test serves the previous cycle's commitment at the same index.
    #[tokio::test]
    async fn a_mined_commitment_the_tip_list_does_not_hold_is_refused() {
        let (mut served, qr_info) = load_qrinfo_2518986_fixture();
        let h_hash = qr_info.mn_list_diff_h.block_hash;
        served.feed_qr_info(qr_info).await.expect("the fixture feeds");
        let h_height = served.block_height(&h_hash).expect("the fixture knows h");
        let isd_type = served.network.isd_llmq_type();

        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        let current = &qr_info.last_commitment_per_index[ALTERED_INDEX];
        let previous = served.masternode_lists[&h_height].quorums[&isd_type]
            .values()
            .find(|quorum| quorum.quorum_entry.quorum_index == current.quorum_index)
            .expect("the list at h holds the previous cycle's commitment at that index")
            .quorum_entry
            .clone();
        assert_ne!(previous.quorum_hash, current.quorum_hash, "a commitment of another cycle");
        assert_eq!(
            served.quorum_status(isd_type, previous.quorum_hash),
            LLMQEntryVerificationStatus::Verified,
            "the replacement verifies on its own"
        );
        let quorum_hash = previous.quorum_hash;
        qr_info.last_commitment_per_index[ALTERED_INDEX] = previous;

        assert_refused_as_not_in_list(&mut engine, qr_info, quorum_hash).await;
    }

    /// A served entry that differs from the listed one is refused, also when a
    /// stored cycle holds its quorum.
    #[test_case(false; "fresh engine")]
    #[test_case(true; "after the cycle is stored")]
    #[tokio::test]
    async fn an_altered_served_entry_is_refused_as_not_in_the_tip_list(stored: bool) {
        let (mut engine, mut qr_info) = load_qrinfo_2518986_fixture();
        let quorum_hash = qr_info.last_commitment_per_index[ALTERED_INDEX].quorum_hash;
        if stored {
            let first = engine.feed_qr_info(qr_info.clone()).await.expect("the fixture feeds");
            assert_eq!(first.stored_cycle_height, Some(2518848));
            let cycles = engine.rotated_quorums_per_cycle.clone();
            let again =
                engine.feed_qr_info(qr_info.clone()).await.expect("the same QRInfo feeds again");
            assert_eq!(again.fully_verified_count, 32);
            assert!(
                engine.rotated_quorums_per_cycle == cycles,
                "and leaves the stored cycles alone"
            );
            assert!(
                engine.rotated_quorums_per_cycle.values().any(|cycle| cycle
                    .values()
                    .any(|entry| entry.quorum_entry.quorum_hash == quorum_hash)),
                "a quorum of a stored cycle"
            );
        }
        qr_info.last_commitment_per_index[ALTERED_INDEX].quorum_vvec_hash =
            QuorumVVecHash::all_zeros();

        assert_refused_as_not_in_list(&mut engine, qr_info, quorum_hash).await;
    }

    /// Returns an engine and the `qrinfo` dashd v23.1.8 served at regtest H=597 to a cold start.
    /// Index 1 of `llmq_test_dip0024` is a straggler from cycle 456, and no served diff ends at
    /// 448, its own work block.
    fn load_qrinfo_597_regtest_fixture() -> (TestEngine, QRInfo) {
        let heights = fixture_heights(include_bytes!(
            "../../dash/tests/data/test_DML_diffs/block_container_597.dat"
        ));
        let mut engine = TestEngine::new(
            Network::Regtest,
            Arc::new(RwLock::new(MockHeaderStorage::new(heights))),
        );
        let qr_info = feed_qr_info_merkle_roots(
            &mut engine,
            decode_fixture(include_bytes!("../../dash/tests/data/test_DML_diffs/qrinfo_597.dat")),
        );
        (engine, qr_info)
    }

    /// A straggler whose quarter lists are not served is skipped for the oldest missing list, and
    /// its verified current-cycle peer is still stored.
    #[tokio::test]
    async fn a_straggler_without_its_quarter_lists_is_skipped_for_them() {
        let (mut engine, qr_info) = load_qrinfo_597_regtest_fixture();
        let straggler = qr_info
            .last_commitment_per_index
            .iter()
            .find(|quorum| quorum.quorum_index == Some(1))
            .expect("the fixture serves index 1")
            .clone();

        let feed_result = engine.feed_qr_info(qr_info).await.expect("the QRInfo feeds");

        assert_eq!(feed_result.rotated_quorum_count, 2);
        assert_eq!(feed_result.fully_verified_count, 1);
        assert_eq!(feed_result.stored_cycle_height, Some(576));
        let cycle_hash = engine.block_hash_at(576).unwrap();
        let cycle = engine.rotated_quorums_of_cycle(&cycle_hash).unwrap();
        assert_eq!(cycle.len(), 1);
        assert_eq!(feed_result.complete_cycle_height, None);
        assert!(cycle.contains_key(&0));
        let list_424 = &engine.masternode_lists[&424];
        assert!(
            matches!(engine.coinbase_chain_lock(424, &list_424.block_hash), Some(Some(_))),
            "the held quarter's ChainLock is read from its coinbase"
        );
        let status = engine.quorum_status(straggler.llmq_type, straggler.quorum_hash);
        // The tip diff prunes 376 and 400 before validation; 448 is not served.
        assert_eq!(
            status,
            LLMQEntryVerificationStatus::Skipped(LLMQEntryVerificationSkipStatus::MissedList(376))
        );

        let (mut engine, mut qr_info) = load_qrinfo_597_regtest_fixture();
        qr_info.last_commitment_per_index = vec![straggler];
        let result = engine.feed_qr_info(qr_info).await.unwrap();
        assert_eq!(result.fully_verified_count, 0);
        assert_eq!(result.stored_cycle_height, None);
    }

    #[tokio::test]
    async fn validate_from_qr_info_and_mn_list_diffs() {
        let (mut engine, qr_info) = load_qrinfo_2240504_fixture().await;

        // The 2240504 fixture exercises the current-cycle storage branch
        // (rotating quorums in `mn_list_diff_tip`). A fixture swap that flips
        // this assertion changes which code path the test covers.
        assert!(
            qr_info
                .mn_list_diff_tip
                .new_quorums
                .iter()
                .any(|q| q.llmq_type.is_rotating_quorum_type()),
            "fixture invariant: 2240504 QRInfo must have rotating quorums in mn_list_diff_tip; \
             swap fixture or update assertion if this changes"
        );

        engine.feed_qr_info(qr_info).await.expect("expected to feed_qr_info");

        // Both cycles must be stored: the current cycle from
        // `last_commitment_per_index` and the previous cycle from
        // `validate_and_store_previous_cycle_quorums`. The previous-cycle
        // path uses `masternode_lists[h]`, not `masternode_lists[h-c]`,
        // because the h-c cycle is only mined in the `(h-c, h]` diff range.
        assert_eq!(
            engine.rotated_quorums_per_cycle.len(),
            2,
            "expected both tip and previous rotation cycles stored"
        );

        let newest = engine.latest_masternode_list().expect("expected a newest list");
        for (quorum_type, quorums) in newest.quorums.iter() {
            if [LLMQType::Llmqtype400_85, LLMQType::Llmqtype50_60, LLMQType::Llmqtype400_60]
                .contains(quorum_type)
            {
                continue;
            }
            for quorum_hash in quorums.keys() {
                assert_eq!(
                    engine.quorum_status(*quorum_type, *quorum_hash),
                    LLMQEntryVerificationStatus::Verified,
                    "quorum {quorum_hash} of type {quorum_type} is not verified"
                );
            }
        }
    }

    /// An active set whose cycle base no entry resolves cannot be stored under
    /// any key, however well it verified, and must not abort the feed either.
    #[tokio::test]
    async fn feed_qr_info_stores_no_cycle_without_a_cycle_key() {
        let (mut engine, qr_info) = load_qrinfo_2240504_fixture().await;
        for quorum in qr_info.last_commitment_per_index.iter() {
            engine.forget_block(&quorum.quorum_hash);
        }

        let feed_result = engine
            .feed_qr_info(qr_info)
            .await
            .expect("an unresolvable cycle key must not abort the feed");

        assert!(
            feed_result.stored_cycle_height.is_none(),
            "a cycle without a key must not be stored"
        );
    }

    /// Another rotated commitment's aggregate signature: structurally sound,
    /// so it reaches the BLS check, where it does not verify.
    fn foreign_aggregate_signature(
        quorums: &[QuorumEntry],
        quorum_hash: QuorumHash,
    ) -> BLSSignature {
        quorums
            .iter()
            .find(|q| q.llmq_type.is_rotating_quorum_type() && q.quorum_hash != quorum_hash)
            .expect("fixture must carry a second rotated quorum")
            .all_commitment_aggregated_signature
    }

    /// Applies `edit` to the served entry at `index` and to the same quorum in
    /// the tip diff, so the edited entry passes the tip-list check. The 2240504
    /// fixture's engine does not check coinbases.
    fn edit_served_and_listed(qr_info: &mut QRInfo, index: usize, edit: impl Fn(&mut QuorumEntry)) {
        let served = &mut qr_info.last_commitment_per_index[index];
        let (llmq_type, quorum_hash) = (served.llmq_type, served.quorum_hash);
        edit(served);
        let listed = qr_info
            .mn_list_diff_tip
            .new_quorums
            .iter_mut()
            .find(|quorum| quorum.llmq_type == llmq_type && quorum.quorum_hash == quorum_hash)
            .expect("the tip diff brings the served quorum");
        edit(listed);
    }

    /// A QRInfo whose rotated quorum carries a corrupt
    /// `all_commitment_aggregated_signature` must be rejected rather than
    /// stored: a fully-Verified entry with an invalid aggregate signature
    /// would let bogus signed messages pass IS lock verification.
    #[tokio::test]
    async fn feed_qr_info_rejects_corrupt_aggregate_signature() {
        let (mut engine, mut qr_info) = load_qrinfo_2240504_fixture().await;

        let target = qr_info.last_commitment_per_index[0].quorum_hash;
        // Member reconstruction must reach the aggregate-signature check
        // rather than skip for an unknown block.
        assert!(engine.block_height(&target).is_some(), "fixture must know {target}'s height");

        let cycle_key = served_cycle_key(&engine, &qr_info).await;

        let foreign = foreign_aggregate_signature(&qr_info.last_commitment_per_index, target);
        edit_served_and_listed(&mut qr_info, 0, |quorum| {
            quorum.all_commitment_aggregated_signature = foreign;
        });

        let err = engine.feed_qr_info(qr_info).await.expect_err("corrupt signature must reject");
        assert!(
            matches!(
                err,
                FeedError::Refused(
                    QuorumValidationError::AllCommitmentAggregatedSignatureNotValid(_)
                )
            ),
            "expected aggregate-signature rejection, got {:?}",
            err
        );
        assert!(
            !engine.rotated_quorums_per_cycle.contains_key(&cycle_key),
            "rejected QRInfo must not have stored its cycle"
        );
    }

    /// A QRInfo refused after its diffs applied, here for a current-cycle
    /// quorum whose signature does not verify, leaves the engine as it was
    /// too: neither the lists its diffs built nor the previous cycle it stored
    /// on the way stay behind.
    #[tokio::test]
    async fn a_qr_info_refused_after_its_diffs_applied_leaves_the_engine_as_it_was() {
        let (mut engine, mut qr_info) = load_qrinfo_2240504_fixture().await;
        let target = qr_info.last_commitment_per_index[0].quorum_hash;
        let foreign = foreign_aggregate_signature(&qr_info.last_commitment_per_index, target);
        edit_served_and_listed(&mut qr_info, 0, |quorum| {
            quorum.all_commitment_aggregated_signature = foreign;
        });
        let lists = engine.masternode_lists.clone();
        let cycles = engine.rotated_quorums_per_cycle.clone();
        let chain_locks = engine.coinbase_chain_locks.clone();
        let statuses = engine.quorum_statuses.clone();

        let result = engine.feed_qr_info(qr_info).await;

        assert!(
            matches!(
                result,
                Err(FeedError::Refused(
                    QuorumValidationError::AllCommitmentAggregatedSignatureNotValid(_)
                ))
            ),
            "the current-cycle quorum must be refused, got {result:?}"
        );
        assert!(
            engine.masternode_lists == lists,
            "a refused QRInfo must leave the lists as they were"
        );
        assert!(engine.rotated_quorums_per_cycle == cycles, "and the stored cycles");
        assert_eq!(engine.coinbase_chain_locks, chain_locks, "and the coinbase ChainLocks");
        assert_eq!(engine.quorum_statuses, statuses, "and the quorum statuses");
    }

    /// Header storage answering from `inner`, except that reading the block
    /// `unreadable` fails once it has been read `readable` times, as it does
    /// when its header segment stops reading partway through a feed. When
    /// `hangs`, that read never completes instead.
    struct FailingFrom {
        inner: MockHeaderStorage,
        unreadable: BlockHash,
        readable: usize,
        reads: AtomicUsize,
        hangs: bool,
    }

    impl FailingFrom {
        async fn read<T>(
            &self,
            block_hash: &BlockHash,
            read: StorageResult<T>,
        ) -> StorageResult<T> {
            if *block_hash == self.unreadable
                && self.reads.fetch_add(1, Ordering::Relaxed) >= self.readable
            {
                if self.hangs {
                    std::future::pending::<()>().await;
                }
                return Err(StorageError::ReadFailed("the header segment is unreadable".into()));
            }
            read
        }
    }

    #[async_trait::async_trait]
    impl BlockHeaderStorage for FailingFrom {
        async fn store_headers(&mut self, headers: &[HashedBlockHeader]) -> StorageResult<()> {
            self.inner.store_headers(headers).await
        }
        async fn store_headers_at_height(
            &mut self,
            headers: &[HashedBlockHeader],
            height: u32,
        ) -> StorageResult<()> {
            self.inner.store_headers_at_height(headers, height).await
        }
        async fn load_headers(
            &self,
            range: std::ops::Range<u32>,
        ) -> StorageResult<Vec<HashedBlockHeader>> {
            self.inner.load_headers(range).await
        }
        async fn get_header(&self, height: u32) -> StorageResult<Option<HashedBlockHeader>> {
            let header = self.inner.get_header(height).await;
            match header
                .as_ref()
                .ok()
                .and_then(|header| header.as_ref())
                .map(|header| *header.hash())
            {
                Some(block_hash) => self.read(&block_hash, header).await,
                None => header,
            }
        }
        async fn get_tip_height(&self) -> Option<u32> {
            self.inner.get_tip_height().await
        }
        async fn get_tip(&self) -> Option<BlockHeaderTip> {
            self.inner.get_tip().await
        }
        async fn get_start_height(&self) -> Option<u32> {
            self.inner.get_start_height().await
        }
        async fn get_header_height_by_hash(&self, hash: &BlockHash) -> StorageResult<Option<u32>> {
            self.read(hash, self.inner.get_header_height_by_hash(hash).await).await
        }
        async fn truncate_above(&mut self, target_height: u32) -> StorageResult<()> {
            self.inner.truncate_above(target_height).await
        }
    }

    /// An engine holding `engine`'s lists and cycles over its header chain,
    /// whose reads of `unreadable` fail once it was read `readable` times.
    fn with_reads_failing(
        engine: &TestEngine,
        unreadable: BlockHash,
        readable: usize,
    ) -> MasternodeListEngine<FailingFrom> {
        let inner = {
            let headers = engine.headers();
            let headers = headers.try_read().expect("unlocked");
            MockHeaderStorage {
                heights: headers.heights.clone(),
                merkle_roots: headers.merkle_roots.clone(),
            }
        };
        let headers = Arc::new(RwLock::new(FailingFrom {
            inner,
            unreadable,
            readable,
            reads: AtomicUsize::new(0),
            hangs: false,
        }));
        let mut failing = MasternodeListEngine::new_without_validation(engine.network, headers);
        failing.masternode_lists = engine.masternode_lists.clone();
        failing.rotated_quorums_per_cycle = engine.rotated_quorums_per_cycle.clone();
        failing.quorum_statuses = engine.quorum_statuses.clone();
        failing
    }

    /// Feeds `qr_info` to [`with_reads_failing`]'s engine. Returns the result
    /// and how often `unreadable` was read.
    async fn feed_with_reads_failing(
        engine: &TestEngine,
        qr_info: &QRInfo,
        unreadable: BlockHash,
        readable: usize,
    ) -> (Result<QRInfoFeedResult, FeedError<QuorumValidationError>>, usize) {
        let mut failing = with_reads_failing(engine, unreadable, readable);
        let result = failing.feed_qr_info(qr_info.clone()).await;
        let reads = failing.headers.read().await.reads.load(Ordering::Relaxed);
        (result, reads)
    }

    /// Our header storage failing, at whichever read of a QRInfo's feed, never
    /// refuses the QRInfo, which would pass our failure off as the message's:
    /// the feed fails with `HeaderStorage`, or the read only informed
    /// and the feed goes on without it. That holds for a rotated quorum's
    /// block and for the blocks a diff is applied from and to.
    #[tokio::test]
    async fn a_header_storage_failure_never_refuses_a_qr_info() {
        let (engine, qr_info) = load_qrinfo_2240504_fixture().await;
        let target = qr_info.last_commitment_per_index[0].quorum_hash;
        let blocks = [
            BlockHash::from_byte_array(target.to_byte_array()),
            qr_info.mn_list_diff_h.block_hash,
            qr_info.mn_list_diff_h.base_block_hash,
        ];

        for unreadable in blocks {
            let (result, reads) =
                feed_with_reads_failing(&engine, &qr_info, unreadable, usize::MAX).await;
            assert!(result.is_ok(), "the QRInfo feeds while the storage reads, got {result:?}");
            assert!(reads > 0, "the feed reads {unreadable}");
            for readable in 0..reads {
                let (result, _) =
                    feed_with_reads_failing(&engine, &qr_info, unreadable, readable).await;
                assert!(
                    !matches!(result, Err(FeedError::Refused(_))),
                    "reading {unreadable} failing from its read {readable} on refused the \
                     QRInfo: {result:?}"
                );
            }
        }
    }

    /// Our header storage failing to read a diff's block while its coinbase
    /// proof is checked fails the feed with `HeaderStorage` rather than
    /// refusing the QRInfo, for every diff the QRInfo carries.
    #[tokio::test]
    async fn a_header_storage_failure_never_refuses_a_validated_qr_info() {
        let (engine, mut qr_info) = load_qrinfo_2518986_fixture();
        let blocks: Vec<BlockHash> =
            qr_info_diffs(&mut qr_info).iter().map(|diff| diff.block_hash).collect();

        for unreadable in blocks {
            let validating = |readable| {
                let mut failing = with_reads_failing(&engine, unreadable, readable);
                failing.validator =
                    Some(MasternodeListValidator::new(Arc::clone(&failing.headers)));
                failing
            };
            let mut fed = validating(usize::MAX);
            let result = fed.feed_qr_info(qr_info.clone()).await;
            assert!(result.is_ok(), "the QRInfo feeds while the storage reads, got {result:?}");
            let reads = fed.headers.read().await.reads.load(Ordering::Relaxed);
            assert!(reads > 0, "the feed reads {unreadable}");
            for readable in 0..reads {
                let result = validating(readable).feed_qr_info(qr_info.clone()).await;
                assert!(
                    !matches!(result, Err(FeedError::Refused(_))),
                    "reading {unreadable} failing from its read {readable} on refused the \
                     QRInfo: {result:?}"
                );
            }
        }
    }

    /// A feed that cannot check a quorum again, as when a read of its block fails, keeps the
    /// quorum's earlier verification.
    #[tokio::test]
    async fn a_skipped_quorum_keeps_its_earlier_verification() {
        let (mut engine, qr_info) = load_qrinfo_2240504_fixture().await;
        engine.feed_qr_info(qr_info.clone()).await.expect("the QRInfo feeds");
        let quorum = &qr_info.last_commitment_per_index[0];
        let verified = LLMQEntryVerificationStatus::Verified;
        assert_eq!(engine.quorum_status(quorum.llmq_type, quorum.quorum_hash), verified);
        let unreadable = BlockHash::from_byte_array(quorum.quorum_hash.to_byte_array());
        let (_, reads) = feed_with_reads_failing(&engine, &qr_info, unreadable, usize::MAX).await;

        let mut fed = 0;
        for readable in 0..reads {
            let mut failing = with_reads_failing(&engine, unreadable, readable);
            if failing.feed_qr_info(qr_info.clone()).await.is_ok() {
                fed += 1;
                let status = failing.quorum_status(quorum.llmq_type, quorum.quorum_hash);
                assert_eq!(status, verified, "reads failing from {readable} on");
            }
        }
        assert!(fed > 0, "some failing read only informs the feed");
    }

    /// Stopping the client, as following a fork does, aborts a manager task
    /// still running after a grace period, dropping a QRInfo feed part way.
    /// That leaves the engine as it was, as a refusal does, so a run started
    /// again in the same process does not build on a QRInfo never taken.
    #[tokio::test(start_paused = true)]
    async fn a_qr_info_feed_dropped_part_way_leaves_the_engine_as_it_was() {
        let (engine, qr_info) = load_qrinfo_2240504_fixture().await;
        let quorum_hash = qr_info.last_commitment_per_index[0].quorum_hash;
        let unreadable = BlockHash::from_byte_array(quorum_hash.to_byte_array());
        let mut fed = with_reads_failing(&engine, unreadable, usize::MAX);
        let result = fed.feed_qr_info(qr_info.clone()).await;
        assert!(result.is_ok(), "the QRInfo feeds while the storage reads, got {result:?}");
        assert!(fed.quorum_statuses != engine.quorum_statuses, "a whole feed sets statuses");
        let reads = fed.headers.read().await.reads.load(Ordering::Relaxed);
        assert!(reads > 0, "the feed reads the quorum's block");
        let mut dropped = with_reads_failing(&engine, unreadable, reads - 1);
        dropped.headers.try_write().expect("unlocked").hangs = true;

        let feed = tokio::time::timeout(Duration::from_secs(5), dropped.feed_qr_info(qr_info));
        assert!(feed.await.is_err(), "the feed waits on its last read of the quorum's block");

        assert_eq!(dropped.headers.read().await.reads.load(Ordering::Relaxed), reads);
        assert!(
            dropped.masternode_lists == engine.masternode_lists,
            "a dropped feed must leave the lists as they were"
        );
        assert!(
            dropped.rotated_quorums_per_cycle == engine.rotated_quorums_per_cycle,
            "and the stored cycles"
        );
        assert_eq!(dropped.quorum_statuses, engine.quorum_statuses, "and the quorum statuses");
    }

    /// Following a fork keeps a rotated cycle only when its base shows it was
    /// mined below the fork. Our header storage failing to read the base shows
    /// nothing, so the cycle goes rather than answer for blocks that may have
    /// left the chain.
    #[tokio::test]
    async fn a_fork_drops_a_rotated_cycle_whose_base_cannot_be_read() {
        let fork = 1_000_000;
        let window_end = Network::Mainnet.isd_llmq_type().dkg_window_at_cycle(0).mining_end;
        let mut engine = TestEngine::dummy_with_lists(&[fork]);
        let readable = fork - window_end;
        let unreadable = readable - 24;
        for base in [readable, unreadable] {
            engine.feed_block_height(base, BlockHash::dummy(base));
            engine.rotated_quorums_per_cycle.insert(BlockHash::dummy(base), BTreeMap::new());
        }
        let mut failing = with_reads_failing(&engine, BlockHash::dummy(unreadable), 0);

        failing.truncate_above(fork).await;

        assert_eq!(
            failing.rotated_quorums_per_cycle.keys().collect::<Vec<_>>(),
            vec![&BlockHash::dummy(readable)]
        );
    }

    /// The previous-cycle path is best-effort enrichment, so a corrupt
    /// aggregated signature there must only leave that quorum out of the
    /// stored cycle, never abort the whole feed. The rest of the cycle and
    /// the current cycle must still land verified.
    #[tokio::test]
    async fn feed_qr_info_degrades_previous_cycle_on_corrupt_aggregate_signature() {
        let (mut engine, mut qr_info) = load_qrinfo_2240504_fixture().await;

        let corrupt_position = qr_info
            .mn_list_diff_h
            .new_quorums
            .iter()
            .position(|q| q.llmq_type.is_rotating_quorum_type())
            .expect("fixture must carry rotated quorums in the h diff");
        let corrupted_quorum_hash =
            qr_info.mn_list_diff_h.new_quorums[corrupt_position].quorum_hash;
        let cycle_base = engine
            .rotated_quorum_cycle_base(&qr_info.mn_list_diff_h.new_quorums[corrupt_position])
            .await
            .expect("the headers read")
            .expect("fixture must carry the corrupted quorum's cycle base");
        let previous_cycle_key =
            engine.block_hash_at(cycle_base).expect("expected cycle base hash");
        let foreign_signature =
            foreign_aggregate_signature(&qr_info.mn_list_diff_h.new_quorums, corrupted_quorum_hash);
        qr_info.mn_list_diff_h.new_quorums[corrupt_position].all_commitment_aggregated_signature =
            foreign_signature;
        let h_block_hash = qr_info.mn_list_diff_h.block_hash;

        let feed_result = engine
            .feed_qr_info(qr_info)
            .await
            .expect("previous-cycle corruption must not abort the feed");

        let h_height = engine.block_height(&h_block_hash).expect("expected the h height");
        let rotating_at_h = engine
            .masternode_lists
            .get(&h_height)
            .and_then(|list| list.quorums.get(&engine.network.isd_llmq_type()))
            .expect("expected rotated quorums on the list at h")
            .len();
        let previous_cycle = engine
            .rotated_quorums_per_cycle
            .get(&previous_cycle_key)
            .expect("the rest of the previous cycle must still be stored");
        assert!(
            !previous_cycle.values().any(|q| q.quorum_entry.quorum_hash == corrupted_quorum_hash),
            "the corrupted quorum must be left out of the stored cycle"
        );
        assert_eq!(
            previous_cycle.len(),
            rotating_at_h - 1,
            "degradation must drop the corrupted quorum and nothing else"
        );
        assert!(
            previous_cycle.values().all(|q| engine
                .quorum_status(q.quorum_entry.llmq_type, q.quorum_entry.quorum_hash)
                == LLMQEntryVerificationStatus::Verified),
            "every stored previous-cycle quorum must be verified"
        );
        assert!(feed_result.all_fully_verified(), "the current cycle must still verify fully");
        assert!(
            feed_result.stored_cycle_height.is_some(),
            "the current cycle must still be stored"
        );
    }

    /// Only a cycle's own verified quorums fill its slots, and later QRInfo feeds complete it.
    #[tokio::test]
    async fn qr_info_completes_a_partial_cycle() {
        let (mut engine, qr_info) = load_qrinfo_2518986_fixture();
        let cycle_key = served_cycle_key(&engine, &qr_info).await;
        let cycle_height = engine.block_height(&cycle_key).unwrap();
        let ty = engine.network().isd_llmq_type();
        assert_eq!(ty.active_quorum_count(), 32);
        let older = qr_info
            .last_commitment_per_index
            .iter()
            .find(|quorum| quorum.quorum_index == Some(0))
            .unwrap();
        assert!(engine.rotated_quorum_cycle_base(older).await.unwrap().unwrap() < cycle_height);

        let result = engine.feed_qr_info(qr_info).await.unwrap();
        assert!(result.all_fully_verified());
        assert_eq!(result.stored_cycle_height, Some(cycle_height));
        assert_eq!(result.complete_cycle_height, None);
        let cycle = engine.rotated_quorums_of_cycle(&cycle_key).unwrap();
        assert_eq!(cycle.len(), 31);
        assert!(!cycle.contains_key(&0));
        for quorum in cycle.values() {
            assert_eq!(
                engine.rotated_quorum_cycle_base(&quorum.quorum_entry).await.unwrap(),
                Some(cycle_height)
            );
        }
        let mut lock = mainnet_fixture_is_lock();
        lock.cyclehash = cycle_key;
        lock.inputs[0].vout = 3;
        lock.signature = BLSSignature::from([1; 96]);
        assert_eq!(
            (lock.request_id().unwrap().as_byte_array()[31] >> 2) & 31,
            0,
            "DIP-24 selects the missing slot"
        );
        assert!(matches!(
            InstantLockValidator::new(cycle).validate(&lock),
            Err(ValidationError::MissingQuorumData)
        ));

        let (mut engine, mut remaining) = load_qrinfo_2240504_fixture().await;
        let cycle_key = served_cycle_key(&engine, &remaining).await;
        let cycle_height = engine.block_height(&cycle_key).unwrap();
        let expected = build_cycle_quorum_map(
            remaining.last_commitment_per_index.iter().cloned().map(Into::into).collect(),
            ty,
        )
        .unwrap();
        let first = remaining.last_commitment_per_index.remove(0);
        let mut partial = remaining.clone();
        partial.last_commitment_per_index = vec![first.clone()];
        let result = engine.feed_qr_info(partial).await.unwrap();
        assert_eq!(result.stored_cycle_height, Some(cycle_height));
        assert_eq!(result.complete_cycle_height, None);
        let cycle = engine.rotated_quorums_of_cycle(&cycle_key).unwrap();
        assert_eq!(cycle.len(), 1);
        assert_eq!(cycle.values().next().unwrap().quorum_entry, first);
        assert!(!fills_every_slot(cycle, ty));

        let result = engine.feed_qr_info(remaining).await.unwrap();
        assert!(!result.all_fully_verified());
        assert_eq!(result.stored_cycle_height, Some(cycle_height));
        assert_eq!(result.complete_cycle_height, Some(cycle_height));
        let cycle = engine.rotated_quorums_of_cycle(&cycle_key).unwrap();
        assert!(fills_every_slot(cycle, ty));
        assert_eq!(cycle.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
        for (index, quorum) in cycle {
            assert_eq!(quorum.quorum_entry, expected[index].quorum_entry);
        }
        lock.cyclehash = cycle_key;
        assert!(matches!(
            InstantLockValidator::new(cycle).validate(&lock),
            Err(ValidationError::InvalidSignature(_))
        ));

        // This signed lock is captured with its cycle, without the original QRInfo.
        let fixture = TestEngine::mainnet_fixture();
        let lock = mainnet_fixture_is_lock();
        let quorum = fixture.rotated_quorums_of_cycle(&lock.cyclehash).unwrap()[&23].clone();
        let mut engine = TestEngine::new(Network::Mainnet, fixture.headers());
        engine.set_quorum_status(
            ty,
            quorum.quorum_entry.quorum_hash,
            LLMQEntryVerificationStatus::Verified,
        );
        engine.store_cycle_if_fully_verified(lock.cyclehash, vec![quorum], ty).await.unwrap();
        let cycle = engine.rotated_quorums_of_cycle(&lock.cyclehash).unwrap();
        assert_eq!(cycle.len(), 1);
        InstantLockValidator::new(cycle).validate(&lock).unwrap();
    }

    /// Complete cycles stay immutable, while partial cycles accept missing slots.
    #[tokio::test]
    async fn store_cycle_if_fully_verified_short_circuits() {
        let (mut engine, qr_info) = load_qrinfo_2240504_fixture().await;
        let cycle_key = served_cycle_key(&engine, &qr_info).await;
        engine.feed_qr_info(qr_info.clone()).await.unwrap();
        let original_cycle = engine.rotated_quorums_of_cycle(&cycle_key).unwrap().clone();

        let result = engine.feed_qr_info(qr_info).await.unwrap();
        assert_eq!(result.stored_cycle_height, None);
        assert_eq!(engine.rotated_quorums_of_cycle(&cycle_key), Some(&original_cycle));

        let (mut engine, qr_info) = load_qrinfo_2240504_fixture().await;
        let mut partial = qr_info.clone();
        partial.last_commitment_per_index.remove(0);
        engine.feed_qr_info(partial.clone()).await.unwrap();
        assert_eq!(engine.rotated_quorums_of_cycle(&cycle_key).unwrap().len(), 31);

        engine.feed_qr_info(qr_info).await.unwrap();
        assert_eq!(engine.rotated_quorums_of_cycle(&cycle_key), Some(&original_cycle));

        let (mut engine, _) = load_qrinfo_2240504_fixture().await;
        engine.feed_qr_info(partial.clone()).await.unwrap();
        let stored_before = engine.rotated_quorums_of_cycle(&cycle_key).unwrap().clone();
        partial.last_commitment_per_index.truncate(1);
        engine.feed_qr_info(partial).await.unwrap();
        assert_eq!(engine.rotated_quorums_of_cycle(&cycle_key), Some(&stored_before));
    }

    /// The non-rotating quorums of the newest list still to validate ask for
    /// the list at their work block, oldest first, each from the nearest lower
    /// list the engine holds. A list held without its coinbase ChainLock is
    /// asked for from its own block.
    #[tokio::test]
    async fn missing_work_block_list_requests_target_unverified_non_rotating_quorums() {
        use dashcore::sml::llmq_type::QUORUM_MEMBER_LIST_OFFSET;
        use std::sync::Arc;

        let work = |mined: CoreBlockHeight| mined - QUORUM_MEMBER_LIST_OFFSET;
        let tip = 2_000_000;
        // Mined heights of the quorums of the tip list.
        let first = 1_000_008;
        let second = 1_999_008;
        let held = 1_995_008;
        let verified = 1_999_108;
        let rotating = 1_999_208;
        let retired = 1_999_308;
        let no_work_block = 1_999_408;
        let not_in_chain = BlockHash::dummy(42);
        let older_list = 1_500_000;

        let blocks: Vec<_> = [
            first,
            work(first),
            second,
            work(second),
            held,
            work(held),
            // The skipped quorums' work blocks are known, so only their filter
            // leaves them out.
            verified,
            work(verified),
            rotating,
            work(rotating),
            retired,
            work(retired),
            no_work_block,
            older_list,
            tip,
        ]
        .into_iter()
        .map(|height| (height, BlockHash::dummy(height)))
        .collect();
        let mut engine = engine_knowing_blocks(&blocks);
        assert!(
            engine.missing_work_block_list_requests().await.expect("the headers read").is_empty(),
            "no list, no request"
        );

        let mut quorum = |llmq_type, block_hash, verified| {
            engine.set_quorum_status(llmq_type, block_hash, verified);
            QualifiedQuorumEntry::from(quorum_entry(llmq_type, block_hash, None))
        };
        let unknown = LLMQEntryVerificationStatus::Unknown;
        let quorums = [
            quorum(LLMQType::Llmqtype400_60, BlockHash::dummy(second), unknown.clone()),
            quorum(LLMQType::Llmqtype400_60, BlockHash::dummy(first), unknown.clone()),
            quorum(LLMQType::Llmqtype400_60, BlockHash::dummy(held), unknown.clone()),
            quorum(LLMQType::Llmqtype400_60, not_in_chain, unknown.clone()),
            quorum(LLMQType::Llmqtype400_60, BlockHash::dummy(no_work_block), unknown.clone()),
            // Mined in the same block as a 400_60 quorum: one request for both.
            quorum(LLMQType::Llmqtype100_67, BlockHash::dummy(second), unknown.clone()),
            quorum(
                LLMQType::Llmqtype400_85,
                BlockHash::dummy(verified),
                LLMQEntryVerificationStatus::Verified,
            ),
            quorum(LLMQType::Llmqtype60_75, BlockHash::dummy(rotating), unknown.clone()),
            // Retired on mainnet at this height.
            quorum(LLMQType::Llmqtype50_60, BlockHash::dummy(retired), unknown),
        ];
        let mut quorum_map: BTreeMap<LLMQType, BTreeMap<QuorumHash, Arc<QualifiedQuorumEntry>>> =
            BTreeMap::new();
        for entry in quorums {
            quorum_map
                .entry(entry.quorum_entry.llmq_type)
                .or_default()
                .insert(entry.quorum_entry.quorum_hash, Arc::new(entry));
        }
        engine
            .masternode_lists
            .insert(older_list, MasternodeList::empty(BlockHash::dummy(older_list), older_list));
        engine
            .masternode_lists
            .insert(work(held), MasternodeList::empty(BlockHash::dummy(work(held)), work(held)));
        engine.masternode_lists.insert(
            tip,
            MasternodeList::build(BTreeMap::new(), quorum_map, BlockHash::dummy(tip), tip).build(),
        );

        assert_eq!(
            engine.missing_work_block_list_requests().await.expect("the headers read"),
            vec![
                (BlockHash::all_zeros(), BlockHash::dummy(work(first))),
                (BlockHash::dummy(work(held)), BlockHash::dummy(work(held))),
                (BlockHash::dummy(work(held)), BlockHash::dummy(work(second))),
            ],
            "a work block below every list starts from the empty list, and a list held without \
             its coinbase ChainLock is asked for from its own block"
        );

        engine.coinbase_chain_locks.insert(work(held), (BlockHash::dummy(work(held)), None));
        assert_eq!(
            engine.missing_work_block_list_requests().await.expect("the headers read"),
            vec![
                (BlockHash::all_zeros(), BlockHash::dummy(work(first))),
                (BlockHash::dummy(work(held)), BlockHash::dummy(work(second))),
            ],
            "a list held with its coinbase ChainLock is not asked for"
        );
    }

    /// A quorum whose block our header storage cannot read fails the scan for the work-block
    /// lists to ask for.
    #[tokio::test]
    async fn a_quorum_whose_block_does_not_read_fails_the_scan() {
        let work = |mined: CoreBlockHeight| mined - QUORUM_MEMBER_LIST_OFFSET;
        let (tip, unreadable, readable) = (2_000_000, 1_999_008, 1_999_208);
        let blocks: Vec<_> = [unreadable, work(unreadable), readable, work(readable), tip]
            .into_iter()
            .map(|height| (height, BlockHash::dummy(height)))
            .collect();
        let mut engine = engine_knowing_blocks(&blocks);
        let mut quorums: BTreeMap<QuorumHash, Arc<QualifiedQuorumEntry>> = BTreeMap::new();
        for mined in [unreadable, readable] {
            let entry = quorum_entry(LLMQType::Llmqtype400_60, BlockHash::dummy(mined), None);
            quorums.insert(entry.quorum_hash, Arc::new(entry.into()));
        }
        let quorums = BTreeMap::from([(LLMQType::Llmqtype400_60, quorums)]);
        engine.masternode_lists.insert(
            tip,
            MasternodeList::build(BTreeMap::new(), quorums, BlockHash::dummy(tip), tip).build(),
        );
        let failing = with_reads_failing(&engine, BlockHash::dummy(unreadable), 0);

        assert!(failing.missing_work_block_list_requests().await.is_err());
    }

    /// The tip list of an engine holding `quorums` (type, mined height,
    /// status) at `tip`, with an older list at `older_list`. Every quorum's
    /// block and work block are known, and so are `extra_blocks`.
    fn engine_with_tip_quorums(
        quorums: &[(LLMQType, CoreBlockHeight, LLMQEntryVerificationStatus)],
        older_list: CoreBlockHeight,
        tip: CoreBlockHeight,
        extra_blocks: &[CoreBlockHeight],
    ) -> TestEngine {
        let mut heights = vec![older_list, tip];
        heights.extend_from_slice(extra_blocks);
        for (_, mined, _) in quorums {
            heights.extend([*mined, mined - QUORUM_MEMBER_LIST_OFFSET]);
        }
        let blocks: Vec<_> =
            heights.into_iter().map(|height| (height, BlockHash::dummy(height))).collect();
        let mut engine = engine_knowing_blocks(&blocks);
        let mut quorum_map: BTreeMap<LLMQType, BTreeMap<QuorumHash, Arc<QualifiedQuorumEntry>>> =
            BTreeMap::new();
        for (llmq_type, mined, verified) in quorums {
            let entry: QualifiedQuorumEntry =
                quorum_entry(*llmq_type, BlockHash::dummy(*mined), None).into();
            engine.set_quorum_status(*llmq_type, BlockHash::dummy(*mined), verified.clone());
            quorum_map
                .entry(*llmq_type)
                .or_default()
                .insert(BlockHash::dummy(*mined), Arc::new(entry));
        }
        engine
            .masternode_lists
            .insert(older_list, MasternodeList::empty(BlockHash::dummy(older_list), older_list));
        engine.masternode_lists.insert(
            tip,
            MasternodeList::build(BTreeMap::new(), quorum_map, BlockHash::dummy(tip), tip).build(),
        );
        engine
    }

    /// A diff from `base` to `tip` that adds the quorums mined at `mined`.
    fn tip_update(
        base: CoreBlockHeight,
        tip: CoreBlockHeight,
        mined: &[(LLMQType, CoreBlockHeight)],
    ) -> MnListDiff {
        MnListDiff {
            base_block_hash: BlockHash::dummy(base),
            block_hash: BlockHash::dummy(tip),
            new_quorums: mined
                .iter()
                .map(|(llmq_type, mined)| quorum_entry(*llmq_type, BlockHash::dummy(*mined), None))
                .collect(),
            ..MnListDiff::dummy_between(0, 0)
        }
    }

    /// A tip update asks for at most the quorums of each type its blocks can
    /// bring, one per mining window they overlap and no more than are active,
    /// newest first.
    #[tokio::test]
    async fn missing_work_block_list_requests_for_are_capped_per_update() {
        let work = |mined: CoreBlockHeight| mined - QUORUM_MEMBER_LIST_OFFSET;
        let tip = 2_000_000;
        let older_list = 1_000_000;
        let interval = LLMQType::Llmqtype400_60.dkg_interval();
        let active = LLMQType::Llmqtype400_60.active_quorum_count();
        assert_eq!((interval, active), (288, 4), "the heights below assume mainnet 400_60");
        // One 400_60 quorum per interval, newest first, one more than are active.
        let mined: Vec<_> = (0..=active).map(|back| 1_999_872 - back * interval).collect();
        let other_type = 1_999_968;
        let invalid = 1_999_992;
        let unknown = LLMQEntryVerificationStatus::Unknown;
        let mut quorums: Vec<_> =
            mined.iter().map(|m| (LLMQType::Llmqtype400_60, *m, unknown.clone())).collect();
        quorums.push((LLMQType::Llmqtype100_67, other_type, unknown));
        quorums.push((
            LLMQType::Llmqtype100_67,
            invalid,
            LLMQEntryVerificationStatus::Invalid(QuorumValidationError::InvalidQuorumSignature),
        ));
        let added: Vec<_> = quorums.iter().map(|(llmq_type, m, _)| (*llmq_type, *m)).collect();
        let one_block = tip - 1;
        let two_intervals = tip - 2 * interval;
        let ten_intervals = tip - 10 * interval;
        let held = work(mined[1]);
        let mut engine = engine_with_tip_quorums(
            &quorums,
            older_list,
            tip,
            &[one_block, two_intervals, ten_intervals],
        );

        assert_eq!(
            engine
                .missing_work_block_list_requests_for(&tip_update(one_block, tip, &added))
                .await
                .unwrap(),
            vec![
                (BlockHash::dummy(older_list), BlockHash::dummy(work(mined[0]))),
                (BlockHash::dummy(older_list), BlockHash::dummy(work(other_type))),
            ],
            "one block brings at most one quorum of each type, the newest; an invalid one needs \
             no list"
        );
        engine.masternode_lists.insert(held, MasternodeList::empty(BlockHash::dummy(held), held));
        engine.coinbase_chain_locks.insert(held, (BlockHash::dummy(held), None));
        assert_eq!(
            engine
                .missing_work_block_list_requests_for(&tip_update(two_intervals, tip, &added))
                .await
                .unwrap(),
            vec![
                (BlockHash::dummy(older_list), BlockHash::dummy(work(mined[2]))),
                (BlockHash::dummy(held), BlockHash::dummy(work(mined[0]))),
                (BlockHash::dummy(held), BlockHash::dummy(work(other_type))),
            ],
            "two intervals overlap three mining windows; a list the engine holds is not asked for"
        );
        let requests = engine
            .missing_work_block_list_requests_for(&tip_update(ten_intervals, tip, &added))
            .await
            .unwrap();
        assert_eq!(
            requests.len(),
            4,
            "the four active 400_60 quorums less the held one, and the 100_67 one"
        );
        assert!(
            !requests.contains(&(BlockHash::dummy(older_list), BlockHash::dummy(work(mined[4]))))
        );
    }

    /// One block per mining window: a run of blocks that ends in the next
    /// window may bring the quorums of both.
    #[test]
    fn max_new_quorums_counts_the_mining_windows_a_run_overlaps() {
        let llmq_type = LLMQType::Llmqtype100_67;
        let window = llmq_type.dkg_window_at_cycle(0);
        assert_eq!(
            (llmq_type.dkg_interval(), window.mining_start, window.mining_end),
            (24, 10, 18)
        );
        // After the commitment at 18, the next window starts at 24 + 10.
        assert_eq!(super::max_new_quorums(LLMQType::Llmqtype100_67, 16), 1, "19..=34");
        assert_eq!(super::max_new_quorums(LLMQType::Llmqtype100_67, 17), 2, "18..=34");
        assert_eq!(super::max_new_quorums(LLMQType::Llmqtype100_67, 1), 1);
        assert_eq!(
            super::max_new_quorums(LLMQType::Llmqtype100_67, 100_000),
            llmq_type.active_quorum_count() as usize
        );
    }

    /// A list built from the empty list takes the status other lists hold
    /// for its quorums, so validating its copy never undoes a `Verified`.
    #[tokio::test]
    async fn a_list_from_the_empty_list_keeps_a_verified_quorum_verified() {
        let llmq_type = LLMQType::Llmqtype100_67;
        let (below, older_list, tip, mined) = (1_998_995, 1_999_000, 2_000_000, 1_998_992);
        let quorum_hash = BlockHash::dummy(mined);
        let mut engine = engine_with_tip_quorums(
            &[(llmq_type, mined, LLMQEntryVerificationStatus::Verified)],
            older_list,
            tip,
            &[below],
        );
        let complete = MnListDiff::dummy(0, 1);

        engine
            .apply_diff(MnListDiff {
                base_block_hash: BlockHash::all_zeros(),
                merkle_hashes: complete.merkle_hashes,
                new_masternodes: complete.new_masternodes,
                quorums_chainlock_signatures: vec![QuorumCLSigObject {
                    signature: BLSSignature::from([1; 96]),
                    index_set: vec![0],
                }],
                ..tip_update(0, below, &[(llmq_type, mined)])
            })
            .await
            .expect("the list below applies");

        for height in [below, tip] {
            assert_eq!(
                engine.quorum_status(llmq_type, quorum_hash),
                LLMQEntryVerificationStatus::Verified,
                "at {height}"
            );
        }
    }

    /// A quorum the work-block list a tip update asked for shows `Invalid`
    /// stays `Invalid` on later tip updates: it is never served, and never
    /// degrades to a missed list.
    #[tokio::test]
    async fn a_quorum_validated_invalid_stays_invalid_on_later_tip_updates() {
        let llmq_type = LLMQType::Llmqtype100_67;
        let (older_list, tip, mined) = (1_999_000, 2_000_000, 1_999_992);
        let work = mined - QUORUM_MEMBER_LIST_OFFSET;
        let quorum_hash = BlockHash::dummy(mined);
        // The last tip update prunes the work-block list, but not the tip list.
        let retention = engine_with_tip_quorums(&[], older_list, tip, &[]).retention_window();
        let next_tips = [tip + 1, tip + 2, tip + retention];
        let mut engine = engine_with_tip_quorums(
            &[(llmq_type, mined, LLMQEntryVerificationStatus::Unknown)],
            older_list,
            tip,
            &[tip - 1, next_tips[0], next_tips[1], next_tips[2]],
        );
        // Well formed and ChainLock-signed, so only its signers decide: the
        // work-block list has no members, so its signature cannot verify.
        let list = engine.masternode_lists.get_mut(&tip).expect("tip list");
        let quorum = Arc::make_mut(
            Arc::make_mut(&mut list.quorums)
                .get_mut(&llmq_type)
                .and_then(|quorums| quorums.get_mut(&quorum_hash))
                .expect("the quorum"),
        );
        let size = llmq_type.size() as usize;
        quorum.quorum_entry.signers = vec![true; size];
        quorum.quorum_entry.valid_members = vec![true; size];
        quorum.quorum_entry.quorum_public_key = BLSPublicKey::from([1; 48]);
        quorum.quorum_entry.threshold_sig = BLSSignature::from([1; 96]);
        quorum.quorum_entry.all_commitment_aggregated_signature = BLSSignature::from([1; 96]);
        quorum.verifying_chain_lock_signature =
            Some(VerifyingChainLockSignaturesType::NonRotating(BLSSignature::from([1; 96])));

        let status = |engine: &TestEngine| {
            engine.masternode_lists.values().next_back().and_then(|list| {
                list.quorums.get(&llmq_type)?.get(&quorum_hash)?;
                Some(engine.quorum_status(llmq_type, quorum_hash))
            })
        };
        assert_eq!(
            engine
                .missing_work_block_list_requests_for(&tip_update(
                    tip - 1,
                    tip,
                    &[(llmq_type, mined)]
                ))
                .await
                .unwrap(),
            vec![(BlockHash::dummy(older_list), BlockHash::dummy(work))]
        );
        engine.apply_diff(MnListDiff::dummy_between(older_list, work)).await.expect("work list");
        assert!(
            matches!(status(&engine), Some(LLMQEntryVerificationStatus::Invalid(_))),
            "{:?}",
            status(&engine)
        );

        let mut base = tip;
        for next in next_tips {
            engine.apply_diff(MnListDiff::dummy_between(base, next)).await.expect("tip update");
            base = next;
            assert!(
                matches!(status(&engine), Some(LLMQEntryVerificationStatus::Invalid(_))),
                "at {next}: {:?}",
                status(&engine)
            );
            assert!(
                engine.quorum_entry_at_height(llmq_type, quorum_hash, next).is_none(),
                "at {next}: an invalid quorum is never served"
            );
        }
        assert!(!engine.masternode_lists.contains_key(&work), "the work-block list is pruned");
    }

    #[test_case(FeedError::HeaderStorage(StorageError::ReadFailed("unreadable".into())) => false; "header storage")]
    #[test_case(SmlError::BlockHashLookupFailed(BlockHash::dummy(1)).into() => false; "block hash lookup failed")]
    #[test_case(SmlError::MissingStartMasternodeList(BlockHash::dummy(1)).into() => false; "missing start list")]
    #[test_case(SmlError::BaseBlockHashMismatch { expected: BlockHash::dummy(1), found: BlockHash::dummy(2) }.into() => false; "base block hash mismatch")]
    #[test_case(SmlError::BaseBlockNotGenesis(BlockHash::dummy(1)).into() => false; "base block not genesis")]
    #[test_case(SmlError::CorruptedCodeExecution("bug".into()).into() => false; "corrupted code execution")]
    #[test_case(SmlError::InvalidCoinbaseProof(BlockHash::dummy(1)).into() => true; "invalid coinbase proof")]
    #[test_case(SmlError::InvalidIndexInSignatureSet(3).into() => true; "invalid signature set index")]
    #[test_case(SmlError::IncompleteMnListDiff.into() => false; "incomplete diff")]
    #[test_case(SmlError::IncompleteSignatureSet.into() => false; "incomplete signature set")]
    #[test_case(SmlError::CoinbaseCommitmentMismatch(BlockHash::dummy(1)).into() => false; "coinbase commitment mismatch")]
    fn a_refused_diff_is_blamed_only_when_our_state_cannot_explain_it(
        error: FeedError<SmlError>,
    ) -> bool {
        error.blames_peer()
    }

    /// A `Llmqtype100_67` quorum of the 2240504 fixture, mined at 2240448.
    /// Its work block 2240440 is the end of the fixture diff from 2240416, a
    /// block whose coinbase carries a ChainLock.
    const COINBASE_QUORUM: &str =
        "000000000000002404a1bb45859b9d641d6579829648b675cc0b0bbaa55a4b89";
    const COINBASE_QUORUM_WORK_DIFF: (CoreBlockHeight, CoreBlockHeight) = (2240416, 2240440);
    /// A fixture diff ending at another block whose coinbase carries a ChainLock.
    const OTHER_CHAIN_LOCK_DIFF: (CoreBlockHeight, CoreBlockHeight) = (2240440, 2240464);

    fn coinbase_quorum() -> QuorumHash {
        COINBASE_QUORUM.parse().expect("a quorum hash")
    }

    /// The coinbase quorum's status.
    fn coinbase_quorum_status(engine: &TestEngine) -> LLMQEntryVerificationStatus {
        engine.quorum_status(LLMQType::Llmqtype100_67, coinbase_quorum())
    }

    /// The 2240504 fixture's diffs, by base and end height.
    fn fixture_diffs() -> FixtureDiffs {
        decode_fixture(include_bytes!(
            "../../dash/tests/data/test_DML_diffs/mnlistdiffs_2240504.dat"
        ))
    }

    /// The ChainLock signature `diff`'s coinbase carries.
    fn coinbase_signature(diff: &mut MnListDiff) -> &mut BLSSignature {
        match &mut diff.coinbase_tx.special_transaction_payload {
            Some(TransactionPayload::CoinbasePayloadType(payload)) => {
                payload.best_cl_signature.as_mut().expect("a version 3 coinbase")
            }
            other => panic!("a coinbase payload, got {other:?}"),
        }
    }

    /// A `Llmqtype100_67` quorum of the 2240504 fixture. Its DKG starts at
    /// 2239488, so its commitment is mined by 2239506, and its work block is
    /// 2239480. The 2240056 list holds it, the 2240504 list no longer does.
    const RETIRED_QUORUM: &str = "00000000000000158b3785cad03b0c6ea72ff0e9f65a15e5948c5ef5541963d5";

    /// A quorum retired before the newest list still waits for its work-block
    /// list and verifies once it arrives. A lookup after it was mined, above
    /// the nearest list, resolves it from the next list.
    #[tokio::test]
    async fn a_quorum_retired_before_the_newest_list_verifies_and_resolves() {
        let quorum_hash: QuorumHash = RETIRED_QUORUM.parse().expect("a quorum hash");
        let mut diffs = fixture_diffs();
        let mut engine = TestEngine::knowing(
            Network::Mainnet,
            fixture_heights(include_bytes!(
                "../../dash/tests/data/test_DML_diffs/block_container_2240504.dat"
            )),
        );
        for key in [(0, 2227096), (2227096, 2240056), (2227096, 2240504)] {
            engine.apply_diff(diffs.remove(&key).expect("a fixture diff")).await.expect("applies");
        }
        let work_heights = engine.work_heights_awaiting_validation(|_, _| true).await.unwrap();
        assert!(work_heights[&2239480].contains(&(LLMQType::Llmqtype100_67, quorum_hash)));

        engine
            .apply_diff(diffs.remove(&(2227096, 2239480)).expect("the work-block diff"))
            .await
            .expect("the work-block list applies");

        let (height, _) = engine
            .quorum_entry_at_height(LLMQType::Llmqtype100_67, quorum_hash, 2239520)
            .expect("the quorum resolves");
        assert_eq!(height, 2240056);
        assert_eq!(
            engine.quorum_status(LLMQType::Llmqtype100_67, quorum_hash),
            LLMQEntryVerificationStatus::Verified
        );
    }

    /// The ChainLock in the coinbase of the fixture diff `key`.
    fn chain_lock_of(
        diffs: &FixtureDiffs,
        key: (CoreBlockHeight, CoreBlockHeight),
    ) -> BLSSignature {
        *coinbase_signature(&mut diffs[&key].clone())
    }

    /// Serves `signature` in `quorumsCLSigs` for the coinbase quorum alone, in
    /// every diff that brings it.
    fn serve_signature(diffs: &mut FixtureDiffs, signature: BLSSignature) {
        let quorum_hash = coinbase_quorum();
        let mut served_in = 0;
        for diff in diffs.values_mut() {
            let Some(slot) = diff.new_quorums.iter().position(|q| q.quorum_hash == quorum_hash)
            else {
                continue;
            };
            let slot = slot as u16;
            for group in &mut diff.quorums_chainlock_signatures {
                assert!(!group.index_set.contains(&slot) || group.signature != signature);
                group.index_set.retain(|index| *index != slot);
            }
            diff.quorums_chainlock_signatures.retain(|group| !group.index_set.is_empty());
            diff.quorums_chainlock_signatures.push(QuorumCLSigObject {
                signature,
                index_set: vec![slot],
            });
            served_in += 1;
        }
        assert!(served_in >= 2, "the quorum comes with more than one fixture diff");
    }

    /// The diff from `diff`'s block to itself, as Dash Core serves it: the
    /// coinbase and its proof, and no changes.
    fn self_diff(diff: &MnListDiff) -> MnListDiff {
        MnListDiff {
            version: diff.version,
            base_block_hash: diff.block_hash,
            block_hash: diff.block_hash,
            total_transactions: diff.total_transactions,
            merkle_hashes: diff.merkle_hashes.clone(),
            merkle_flags: diff.merkle_flags.clone(),
            coinbase_tx: diff.coinbase_tx.clone(),
            deleted_masternodes: Vec::new(),
            new_masternodes: Vec::new(),
            deleted_quorums: Vec::new(),
            new_quorums: Vec::new(),
            quorums_chainlock_signatures: Vec::new(),
        }
    }

    /// Dash Core selects a non-rotating quorum's members with the ChainLock in
    /// its work block's coinbase (`src/llmq/utils.cpp:87-97`), whatever a diff
    /// serves in `quorumsCLSigs`.
    #[test_case(
        |diffs| serve_signature(diffs, BLSSignature::from([0; 96])), true;
        "zero quorumsCLSigs signature"
    )]
    #[test_case(
        |diffs| serve_signature(diffs, chain_lock_of(diffs, OTHER_CHAIN_LOCK_DIFF)), true;
        "another block's ChainLock in quorumsCLSigs"
    )]
    #[test_case(
        |diffs| {
            let other = chain_lock_of(diffs, OTHER_CHAIN_LOCK_DIFF);
            *coinbase_signature(diffs.get_mut(&COINBASE_QUORUM_WORK_DIFF).unwrap()) = other;
        }, false;
        "another ChainLock in the work block's coinbase"
    )]
    #[tokio::test]
    async fn non_rotating_members_follow_the_work_block_coinbase_not_quorums_cl_sigs(
        edit: fn(&mut FixtureDiffs),
        verified: bool,
    ) {
        let (engine, _) = load_qrinfo_2240504_fixture_with(edit).await;
        let status = coinbase_quorum_status(&engine);
        if verified {
            assert_eq!(status, LLMQEntryVerificationStatus::Verified);
        } else {
            assert!(matches!(status, LLMQEntryVerificationStatus::Invalid(_)), "got {status}");
        }
    }

    /// After a restart the coinbase ChainLocks are gone. The coinbase quorum,
    /// persisted as `status` with the ChainLock of the fixture diff `served`
    /// as its `quorumsCLSigs` value, is skipped and its work-block list asked
    /// for from its own block. Once that diff applies, it verifies.
    #[test_case(LLMQEntryVerificationStatus::Unknown, COINBASE_QUORUM_WORK_DIFF; "unknown, served right")]
    #[test_case(
        LLMQEntryVerificationStatus::Invalid(QuorumValidationError::InvalidQuorumSignature),
        OTHER_CHAIN_LOCK_DIFF;
        "invalid, served wrong"
    )]
    #[tokio::test]
    async fn a_restored_quorum_waits_for_its_work_block_coinbase(
        status: LLMQEntryVerificationStatus,
        served: (CoreBlockHeight, CoreBlockHeight),
    ) {
        let quorum_hash = coinbase_quorum();
        let diffs = fixture_diffs();
        let served = chain_lock_of(&diffs, served);
        let (mut engine, _) = load_qrinfo_2240504_fixture().await;
        for list in engine.masternode_lists.values_mut() {
            if let Some(quorum) = Arc::make_mut(&mut list.quorums)
                .get_mut(&LLMQType::Llmqtype100_67)
                .and_then(|quorums| quorums.get_mut(&quorum_hash))
            {
                Arc::make_mut(quorum).verifying_chain_lock_signature =
                    Some(VerifyingChainLockSignaturesType::NonRotating(served));
            }
        }
        engine.set_quorum_status(LLMQType::Llmqtype100_67, quorum_hash, status);
        let bytes = engine.snapshot().expect("encodes");
        let mut engine =
            TestEngine::from_snapshot(Network::Mainnet, engine.headers(), &bytes).expect("decodes");
        assert!(engine.coinbase_chain_locks.is_empty(), "the snapshot carries no ChainLocks");
        // Like the fixture engine, check no coinbases: the capture's
        // masternodes do not hash to its coinbases' masternode list roots.
        engine.validator = None;

        let work_diff = &diffs[&COINBASE_QUORUM_WORK_DIFF];
        engine.verify_listed_quorums().await;
        assert_eq!(
            coinbase_quorum_status(&engine),
            LLMQEntryVerificationStatus::Skipped(
                LLMQEntryVerificationSkipStatus::MissingChainLock(
                    COINBASE_QUORUM_WORK_DIFF.1,
                    work_diff.block_hash
                )
            )
        );
        let requests = engine.missing_work_block_list_requests().await.expect("the headers read");
        assert!(
            requests.contains(&(work_diff.block_hash, work_diff.block_hash)),
            "the held work-block list is asked for from its own block, got {requests:?}"
        );

        engine.apply_diff(self_diff(work_diff)).await.expect("the diff from its own block applies");
        assert_eq!(coinbase_quorum_status(&engine), LLMQEntryVerificationStatus::Verified);
    }

    /// The coinbase ChainLocks live exactly as long as their lists: pruned
    /// with them, cut with them above a fork, and read only for the block
    /// they were recorded for.
    #[tokio::test]
    async fn coinbase_chain_locks_go_with_their_lists() {
        let heights = [1_000, 2_000, 1_000_000, 1_000_001];
        let mut engine = TestEngine::dummy_with_lists(&heights);
        for height in heights {
            engine.coinbase_chain_locks.insert(height, (BlockHash::dummy(height), None));
        }

        engine.prune_after_extending(1_000_000).await;
        assert!(!engine.masternode_lists.contains_key(&1_000), "below the window");
        assert!(
            engine.coinbase_chain_locks.keys().eq(engine.masternode_lists.keys()),
            "pruned with their lists"
        );

        engine.truncate_above(2_000).await;
        assert_eq!(engine.coinbase_chain_locks.keys().copied().collect::<Vec<_>>(), vec![2_000]);

        assert_eq!(engine.coinbase_chain_lock(2_000, &BlockHash::dummy(2_000)), Some(None));
        engine.coinbase_chain_locks.insert(2_000, (BlockHash::dummy(1), None));
        assert_eq!(
            engine.coinbase_chain_lock(2_000, &BlockHash::dummy(2_000)),
            None,
            "an entry for another block at the height reads as missing"
        );
    }

    /// A coinbase payload of a version this library does not decode still
    /// carries the ChainLock member selection reads: Dash Core only appends
    /// fields in a new version, so it holds the version 3 fields where they
    /// were.
    #[test]
    fn a_newer_coinbase_payload_carries_its_chain_lock() {
        const HEIGHT: CoreBlockHeight = 2_227_096;
        let diff: MnListDiff = deserialize(include_bytes!(
            "../../dash/tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin"
        ))
        .expect("diff");
        let chain_lock = valid_coinbase_chain_lock(&diff.coinbase_tx, HEIGHT);
        assert!(chain_lock.is_some(), "the capture's coinbase carries a ChainLock");

        let newer = diff.coinbase_tx.with_newer_coinbase_payload();

        assert_eq!(valid_coinbase_chain_lock(&newer, HEIGHT), chain_lock);
    }

    /// On an engine that checks coinbases, a restarted engine records the
    /// newest list's coinbase ChainLock from the diff from that block to
    /// itself, and records nothing from one whose coinbase proof or roots fail.
    #[test_case(
        |diff| diff.coinbase_tx.lock_time ^= 1,
        |error| matches!(error, SmlError::InvalidCoinbaseProof(_));
        "off its proof"
    )]
    #[test_case(
        |diff| diff.new_masternodes.push(MasternodeListEntry::dummy(0x11)),
        |error| matches!(error, SmlError::CoinbaseCommitmentMismatch(_));
        "off its roots"
    )]
    #[tokio::test]
    async fn a_self_diff_records_its_coinbase_chain_lock_only_once_proven(
        tamper: fn(&mut MnListDiff),
        expected: fn(&SmlError) -> bool,
    ) {
        let (mut engine, qr_info) = load_qrinfo_2518986_fixture();
        let tip = self_diff(&qr_info.mn_list_diff_tip);
        engine.feed_qr_info(qr_info).await.expect("the fixture feeds");
        let tip_height = engine.block_height(&tip.block_hash).expect("the tip is known");
        let bytes = engine.snapshot().expect("encodes");
        let mut restored =
            TestEngine::from_snapshot(Network::Mainnet, engine.headers(), &bytes).expect("decodes");
        assert!(restored.validator.is_some(), "the restored engine checks coinbases");
        assert!(restored.coinbase_chain_locks.is_empty());

        let mut tampered = tip.clone();
        tamper(&mut tampered);
        match restored.apply_diff(tampered).await {
            Err(FeedError::Refused(error)) if expected(&error) => {}
            other => panic!("the tampered diff is refused, got {other:?}"),
        }
        assert!(restored.coinbase_chain_locks.is_empty(), "a refused diff records nothing");

        restored.apply_diff(tip.clone()).await.expect("the self-diff applies");
        assert!(
            matches!(restored.coinbase_chain_lock(tip_height, &tip.block_hash), Some(Some(_))),
            "the tip's coinbase ChainLock is recorded, got {:?}",
            restored.coinbase_chain_locks.get(&tip_height)
        );
    }

    /// On a devnet the signing cycle can be of another rotating type than the configured
    /// one. Holding as many quorums as the configured type has slots does not complete
    /// it, so a lock it does not verify is deferred and a later QRInfo still merges in.
    #[test]
    fn should_not_complete_a_devnet_cycle_of_another_rotating_type() {
        let lock = mainnet_fixture_is_lock();
        let cycle =
            TestEngine::mainnet_fixture().rotated_quorums_per_cycle[&lock.cyclehash].clone();
        let served = LLMQType::Llmqtype60_75;
        let configured = LLMQType::LlmqtypeDevnetDIP0024;
        let slots = configured.active_quorum_count() as usize;
        assert!(slots < cycle.len(), "the mainnet cycle has more slots than a devnet one");
        let partial: BTreeMap<_, _> = cycle.clone().into_iter().take(slots).collect();

        assert!(!fills_every_slot(&partial, configured));
        assert!(fills_every_slot(&cycle, served));
        assert!(!fills_every_slot(&partial, served));
    }
}
