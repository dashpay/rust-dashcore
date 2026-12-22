use std::collections::{BTreeMap, HashSet};

use dashcore::bls_sig_utils::BlsScheme;
use dashcore::constants::MAX_BLOCK_SIZE;
use dashcore::hash_types::CycleHash;
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::llmq_type::network::NetworkLLMQExt;
use dashcore::sml::message_verification_error::MessageVerificationError;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::{InstantLock, Network, QuorumSigningRequestId};

use key_wallet_manager::WalletInterface;
use thiserror::Error;

use crate::client::DashSpvClient;
use crate::error::{StorageError, StorageResult};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::{BlockHeaderStorage, PersistentBlockHeaderStorage};
use crate::validation::Validator;

/// Why [`InstantLockStructureValidator`] refuses an InstantLock.
#[derive(Debug, Error)]
pub enum InstantLockStructureValidationError {
    #[error("Invalid InstantLock: {0}")]
    InvalidInstantLock(String),
}

/// Why [`InstantLockCycleValidator`] refuses an InstantLock.
#[derive(Debug, Error)]
pub enum InstantLockCycleValidationError {
    #[error("Invalid InstantLock: {0}")]
    InvalidInstantLock(String),
}

/// Why [`InstantLockValidator`] refuses an InstantLock.
#[derive(Debug, Error)]
pub enum InstantLockValidationError {
    #[error("Missing quorum data to decide the InstantLock")]
    MissingQuorumData,

    /// The client will never hold the lock's quorums: masternodes are disabled, or the lock's
    /// cycle is older than the cycle before the newest masternode list's.
    #[error("The client does not keep the quorums of the InstantLock cycle")]
    QuorumsUnavailable,

    #[error("Invalid signature: {0}")]
    InvalidSignature(String),

    /// The lock's `cyclehash` names no block that starts a DKG cycle, so no quorum can sign it.
    #[error("Malformed InstantLock: {0}")]
    Malformed(String),

    /// The header chain could not be read to check the lock's cycle. The lock may still be valid.
    #[error("Cannot read the header chain to check the InstantLock cycle: {0}")]
    HeaderStorage(StorageError),
}

/// Rejects malformed InstantLocks. Needs no quorum data, so it runs before a
/// lock is looked up, queued or cached.
///
/// A malformed lock fails with [`InstantLockStructureValidationError::InvalidInstantLock`].
pub struct InstantLockStructureValidator;

impl InstantLockStructureValidator {
    /// The most inputs a valid InstantLock can carry, as Dash Core caps them.
    /// Its transaction fits in a block, and every input takes at least 41 bytes.
    pub const MAX_INPUTS: usize = MAX_BLOCK_SIZE as usize / 41;
}

impl Validator<&InstantLock> for InstantLockStructureValidator {
    type Error = InstantLockStructureValidationError;

    fn validate(
        &self,
        instant_lock: &InstantLock,
    ) -> Result<(), InstantLockStructureValidationError> {
        if instant_lock.txid == dashcore::Txid::all_zeros() {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(
                "InstantLock transaction ID cannot be zero".to_string(),
            ));
        }

        if instant_lock.signature.is_zeroed() {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(
                "InstantLock signature cannot be zero".to_string(),
            ));
        }

        if instant_lock.inputs.is_empty() {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(
                "InstantLock must have at least one input".to_string(),
            ));
        }

        if instant_lock.inputs.len() > Self::MAX_INPUTS {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(format!(
                "InstantLock has more than {} inputs",
                Self::MAX_INPUTS
            )));
        }

        let mut seen = HashSet::with_capacity(instant_lock.inputs.len());
        if let Some(idx) = instant_lock.inputs.iter().position(|input| !seen.insert(input)) {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(format!(
                "InstantLock input {idx} repeats an earlier input"
            )));
        }

        if let Some(idx) =
            instant_lock.inputs.iter().position(|input| input.txid == dashcore::Txid::all_zeros())
        {
            return Err(InstantLockStructureValidationError::InvalidInstantLock(format!(
                "InstantLock input {idx} has null transaction ID"
            )));
        }

        Ok(())
    }
}

/// Rejects an InstantLock whose `cyclehash` is not a block of the header chain that starts
/// a DKG cycle. Its signature could never be checked, and Dash Core drops such locks on receipt.
pub struct InstantLockCycleValidator {
    /// The height of the lock's cycle block, `None` when the header chain does not hold it.
    cycle_height: Option<CoreBlockHeight>,
    network: Network,
}

impl InstantLockCycleValidator {
    /// A validator for `instant_lock`'s cycle block in `engine`'s header chain.
    pub(crate) async fn new<H: BlockHeaderStorage>(
        instant_lock: &InstantLock,
        engine: &MasternodeListEngine<H>,
    ) -> StorageResult<Self> {
        // `height_of` reads the all-zero hash as genesis, which no lock names.
        let cycle_height = if instant_lock.cyclehash == CycleHash::all_zeros() {
            None
        } else {
            engine.height_of(&instant_lock.cyclehash).await?
        };

        Ok(Self {
            cycle_height,
            network: engine.network(),
        })
    }

    /// Whether the header chain holds the lock's cycle block.
    pub(crate) fn holds_cycle_block(&self) -> bool {
        self.cycle_height.is_some()
    }
}

impl Validator<&InstantLock> for InstantLockCycleValidator {
    type Error = InstantLockCycleValidationError;

    fn validate(&self, instant_lock: &InstantLock) -> Result<(), InstantLockCycleValidationError> {
        let Some(height) = self.cycle_height else {
            return Err(InstantLockCycleValidationError::InvalidInstantLock(format!(
                "InstantLock cycle {} is not a known block",
                instant_lock.cyclehash
            )));
        };

        if self.network.isd_llmq_type().get_cycle_base_height(height) != height {
            return Err(InstantLockCycleValidationError::InvalidInstantLock(format!(
                "InstantLock cycle at height {height} does not start a DKG cycle"
            )));
        }

        Ok(())
    }
}

/// Verifies an InstantLock's signature against the rotated quorums of its
/// cycle. It does not check the lock's structure: run
/// [`InstantLockStructureValidator`] first. Never accept InstantLocks from the
/// network without both.
///
/// Missing quorum data defers validation. A signature that fails against a held quorum is invalid.
pub struct InstantLockValidator {
    /// The rotated quorums of the lock's cycle, by quorum index.
    cycle_quorums: BTreeMap<u16, QualifiedQuorumEntry>,
}

impl Validator<&InstantLock> for InstantLockValidator {
    type Error = InstantLockValidationError;

    fn validate(&self, instant_lock: &InstantLock) -> Result<(), InstantLockValidationError> {
        match self.validate_signature(instant_lock) {
            Ok(()) => Ok(()),
            Err(
                MessageVerificationError::CycleHashNotPresent(_)
                | MessageVerificationError::QuorumIndexNotFound(..),
            ) => Err(InstantLockValidationError::MissingQuorumData),
            Err(error) => Err(InstantLockValidationError::InvalidSignature(format!(
                "InstantLock BLS signature verification failed: {error}"
            ))),
        }
    }
}

impl InstantLockValidator {
    /// Takes the quorums of `instant_lock`'s cycle from `engine`. Fails with
    /// [`InstantLockValidationError::MissingQuorumData`] while the engine does not hold them.
    pub(crate) fn from_engine<H: BlockHeaderStorage>(
        engine: &MasternodeListEngine<H>,
        instant_lock: &InstantLock,
    ) -> Result<Self, InstantLockValidationError> {
        let cycle_quorums = engine
            .rotated_quorums_of_cycle(&instant_lock.cyclehash)
            .ok_or(InstantLockValidationError::MissingQuorumData)?;

        Ok(Self {
            cycle_quorums: cycle_quorums.clone(),
        })
    }

    /// Takes the quorums of `instant_lock`'s cycle from `client`. Fails with
    /// [`InstantLockValidationError::Malformed`] if its `cyclehash` starts no DKG cycle, with
    /// [`InstantLockValidationError::QuorumsUnavailable`] if the client will never hold the
    /// quorums, and with [`InstantLockValidationError::MissingQuorumData`] while it does not yet.
    pub async fn from_client<W: WalletInterface, N: NetworkManager>(
        client: &DashSpvClient<W, N>,
        instant_lock: &InstantLock,
    ) -> Result<Self, InstantLockValidationError> {
        match client.masternode_list_engine() {
            Ok(engine) => Self::from_checked_cycle(Some(&*engine.read().await), instant_lock).await,
            Err(_) => {
                Self::from_checked_cycle::<PersistentBlockHeaderStorage>(None, instant_lock).await
            }
        }
    }

    /// [`Self::from_engine`] after checking that `instant_lock`'s `cyclehash` starts a DKG cycle.
    async fn from_checked_cycle<H: BlockHeaderStorage>(
        engine: Option<&MasternodeListEngine<H>>,
        instant_lock: &InstantLock,
    ) -> Result<Self, InstantLockValidationError> {
        if instant_lock.cyclehash == CycleHash::all_zeros() {
            return Err(InstantLockValidationError::Malformed(
                "InstantLock cycle is the all-zero hash".to_string(),
            ));
        }

        let engine = engine.ok_or(InstantLockValidationError::QuorumsUnavailable)?;
        let cycle = InstantLockCycleValidator::new(instant_lock, engine)
            .await
            .map_err(InstantLockValidationError::HeaderStorage)?;

        // The header chain may lag behind the lock, so a block it does not hold yet proves nothing.
        if let Some(height) = cycle.cycle_height {
            cycle
                .validate(instant_lock)
                .map_err(|e| InstantLockValidationError::Malformed(e.to_string()))?;
            // The engine no longer fetches an older cycle, so a quorum it lacks stays missing.
            if engine.oldest_fetched_cycle_height().is_some_and(|oldest| height < oldest) {
                let validator = Self::from_engine(engine, instant_lock)
                    .map_err(|_| InstantLockValidationError::QuorumsUnavailable)?;
                if matches!(
                    validator.signing_quorum(instant_lock),
                    Err(MessageVerificationError::QuorumIndexNotFound(..))
                ) {
                    return Err(InstantLockValidationError::QuorumsUnavailable);
                }
                return Ok(validator);
            }
        }

        Self::from_engine(engine, instant_lock)
    }

    /// The quorum of the cycle that signs the lock (DIP-24), with the lock's
    /// request id and the quorum index it selects.
    fn signing_quorum(
        &self,
        instant_lock: &InstantLock,
    ) -> Result<(&QualifiedQuorumEntry, QuorumSigningRequestId, u16), MessageVerificationError>
    {
        let cycle_hash = instant_lock.cyclehash;
        let quorums = &self.cycle_quorums;
        let llmq_type = quorums
            .values()
            .next()
            .ok_or(MessageVerificationError::CycleHashNotPresent(cycle_hash))?
            .quorum_entry
            .llmq_type;

        let request_id = instant_lock.request_id().map_err(|e| e.to_string())?;
        // `selectionHash.GetUint64(3)` and the index bits as Dash Core takes them.
        let selection_hash_64 =
            u64::from_le_bytes(request_id.to_byte_array()[24..32].try_into().unwrap());
        let n = llmq_type.active_quorum_count().ilog2();
        let quorum_index = (((1 << n) - 1) & (selection_hash_64 >> (64 - n - 1))) as u16;

        let quorum = quorums
            .get(&quorum_index)
            .ok_or(MessageVerificationError::QuorumIndexNotFound(quorum_index, cycle_hash))?;
        Ok((quorum, request_id, quorum_index))
    }

    fn validate_signature(
        &self,
        instant_lock: &InstantLock,
    ) -> Result<(), MessageVerificationError> {
        let (quorum, request_id, quorum_index) = self.signing_quorum(instant_lock)?;
        let quorum_hash = quorum.quorum_entry.quorum_hash;

        let sign_id = instant_lock
            .sign_id(quorum.quorum_entry.llmq_type, quorum_hash, Some(request_id))
            .map_err(|e| e.to_string())?;

        let result = quorum.verify_message_digest(
            sign_id.to_byte_array(),
            instant_lock.signature,
            BlsScheme::Modern,
        );
        match &result {
            Ok(()) => tracing::info!(
                "IS lock {} verified by quorum {quorum_hash} (index {quorum_index})",
                instant_lock.txid
            ),
            Err(e) => tracing::warn!(
                "IS lock {} failed against quorum {quorum_hash} (index {quorum_index}): {e}",
                instant_lock.txid
            ),
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sml_engine::test_support::{mainnet_fixture_is_lock, TestEngine};
    use crate::test_utils::{FailingFrom, MockHeaderStorage};
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::sml::llmq_type::LLMQType;
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::{BlockHash, OutPoint, QuorumHash};
    use hex_conservative::DisplayHex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use test_case::test_case;
    use tokio::sync::RwLock;

    #[test]
    fn a_well_formed_lock_passes_the_structure_check() {
        assert!(InstantLockStructureValidator.validate(&InstantLock::dummy(0..3)).is_ok());
        let mut largest = InstantLock::dummy(0..1);
        let txid = largest.inputs[0].txid;
        largest.inputs = (0..InstantLockStructureValidator::MAX_INPUTS as u32)
            .map(|vout| OutPoint::new(txid, vout))
            .collect();
        assert!(InstantLockStructureValidator.validate(&largest).is_ok());
    }

    #[test_case(|lock| lock.inputs.clear(), "at least one input"; "no inputs")]
    #[test_case(|lock| lock.signature = dashcore::bls_sig_utils::BLSSignature::from([0; 96]), "signature cannot be zero"; "zero signature")]
    #[test_case(|lock| lock.txid = dashcore::Txid::all_zeros(), "transaction ID cannot be zero"; "null txid")]
    #[test_case(|lock| lock.inputs[1].txid = dashcore::Txid::all_zeros(), "input 1 has null transaction ID"; "null input txid")]
    #[test_case(|lock| lock.inputs = vec![lock.inputs[0]; InstantLockStructureValidator::MAX_INPUTS + 1], "more than 48780 inputs"; "too many inputs")]
    #[test_case(|lock| lock.inputs[2] = lock.inputs[0], "input 2 repeats an earlier input"; "repeated input")]
    fn a_malformed_lock_fails_the_structure_check(malform: fn(&mut InstantLock), reason: &str) {
        let mut is_lock = InstantLock::dummy(0..3);
        malform(&mut is_lock);

        match InstantLockStructureValidator.validate(&is_lock) {
            Err(InstantLockStructureValidationError::InvalidInstantLock(message)) => {
                assert!(message.contains(reason))
            }
            other => panic!("expected InvalidInstantLock({reason}), got {other:?}"),
        }
    }

    #[test_case(Some(288), Network::Mainnet, None; "cycle start")]
    #[test_case(Some(289), Network::Mainnet, Some("does not start a DKG cycle"); "inside a cycle")]
    #[test_case(Some(289), Network::Devnet, Some("does not start a DKG cycle"); "inside a devnet cycle")]
    #[test_case(None, Network::Mainnet, Some("is not a known block"); "unknown block")]
    fn the_cycle_check_accepts_only_known_cycle_starts(
        height: Option<u32>,
        network: Network,
        reason: Option<&str>,
    ) {
        let validator = InstantLockCycleValidator {
            cycle_height: height,
            network,
        };
        match (validator.validate(&InstantLock::dummy(0..1)), reason) {
            (Ok(()), None) => {}
            (Err(InstantLockCycleValidationError::InvalidInstantLock(message)), Some(reason)) => {
                assert!(message.contains(reason))
            }
            (result, reason) => panic!("expected {reason:?}, got {result:?}"),
        }
    }

    /// A `cyclehash` that starts no DKG cycle is malformed. Without masternodes only the all-zero
    /// hash can be told apart. One the header chain does not hold yet only lacks quorum data.
    #[tokio::test]
    async fn the_public_validator_rejects_a_lock_naming_no_cycle() {
        let mut engine = TestEngine::mainnet_fixture();
        let lock = mainnet_fixture_is_lock();
        let validator = InstantLockValidator::from_checked_cycle(Some(&engine), &lock).await;
        validator.unwrap().validate(&lock).unwrap();

        let mut zero_cycle = lock.clone();
        zero_cycle.cyclehash = BlockHash::all_zeros();
        for engine in [Some(&engine), None] {
            assert!(matches!(
                InstantLockValidator::from_checked_cycle(engine, &zero_cycle).await,
                Err(InstantLockValidationError::Malformed(_))
            ));
        }
        let mut inside_cycle = lock.clone();
        let cycle_height = engine.height_of(&lock.cyclehash).await.unwrap().unwrap();
        inside_cycle.cyclehash = engine.block_hash_at(cycle_height + 1).unwrap();
        assert!(matches!(
            InstantLockValidator::from_checked_cycle(Some(&engine), &inside_cycle).await,
            Err(InstantLockValidationError::Malformed(_))
        ));

        let mut unknown_cycle = lock.clone();
        unknown_cycle.cyclehash = BlockHash::from_byte_array([9; 32]);
        assert!(matches!(
            InstantLockValidator::from_checked_cycle(Some(&engine), &unknown_cycle).await,
            Err(InstantLockValidationError::MissingQuorumData)
        ));
        assert!(matches!(
            InstantLockValidator::from_checked_cycle::<MockHeaderStorage>(None, &lock).await,
            Err(InstantLockValidationError::QuorumsUnavailable)
        ));

        let isd_type = Network::Mainnet.isd_llmq_type();
        let oldest = engine.masternode_lists_around_height(0).1.unwrap().known_height;
        let newest = engine.latest_masternode_list().unwrap().known_height;
        let two_cycles_back = isd_type.get_cycle_base_height(newest) - 2 * isd_type.dkg_interval();
        assert!(two_cycles_back > oldest, "the fixture keeps lists of that cycle");
        for old_height in [isd_type.get_cycle_base_height(oldest - 1), two_cycles_back] {
            let mut old_cycle = lock.clone();
            engine.feed_block_height(old_height, BlockHash::dummy(old_height));
            old_cycle.cyclehash = BlockHash::dummy(old_height);
            assert!(matches!(
                InstantLockValidator::from_checked_cycle(Some(&engine), &old_cycle).await,
                Err(InstantLockValidationError::QuorumsUnavailable)
            ));
        }

        let unreadable = MasternodeListEngine::new_without_validation(
            Network::Mainnet,
            Arc::new(RwLock::new(FailingFrom {
                inner: MockHeaderStorage::default(),
                unreadable: lock.cyclehash,
                readable: 0,
                reads: AtomicUsize::new(0),
                hangs: false,
            })),
        );
        assert!(matches!(
            InstantLockValidator::from_checked_cycle(Some(&unreadable), &lock).await,
            Err(InstantLockValidationError::HeaderStorage(_))
        ));
    }

    async fn partial_mainnet_cycle() -> (TestEngine, BlockHash) {
        let (mut engine, qr_info) = TestEngine::mainnet_qr_info_fixture();
        let cycle_hash = engine.block_hash_at(2518848).unwrap();
        engine.feed_qr_info(qr_info).await.unwrap();
        (engine, cycle_hash)
    }

    #[tokio::test]
    async fn a_lock_without_its_quorum_is_not_refuted() {
        let (mut engine, cycle_hash) = partial_mainnet_cycle().await;
        let mut lock = mainnet_fixture_is_lock();
        lock.cyclehash = cycle_hash;
        lock.inputs[0].vout = 3;
        let cycle = engine.rotated_quorums_of_cycle(&cycle_hash).unwrap();
        assert!(!cycle.contains_key(&0));
        let validator = InstantLockValidator::from_engine(&engine, &lock).unwrap();
        assert!(matches!(
            validator.signing_quorum(&lock),
            Err(MessageVerificationError::QuorumIndexNotFound(0, hash)) if hash == cycle_hash
        ));
        assert!(matches!(
            validator.validate(&lock),
            Err(InstantLockValidationError::MissingQuorumData)
        ));

        // A list two cycles newer leaves the cycle below the ones the engine fetches.
        let newer = 2518848 + 2 * Network::Mainnet.isd_llmq_type().dkg_interval();
        engine
            .masternode_lists
            .insert(newer, MasternodeList::empty(BlockHash::dummy(newer), newer));
        assert!(matches!(
            InstantLockValidator::from_checked_cycle(Some(&engine), &lock).await,
            Err(InstantLockValidationError::QuorumsUnavailable)
        ));
        let mut held = mainnet_fixture_is_lock();
        held.cyclehash = cycle_hash;
        assert!(InstantLockValidator::from_checked_cycle(Some(&engine), &held).await.is_ok());
    }

    #[test_case(false; "partial cycle")]
    #[test_case(true; "complete cycle")]
    #[tokio::test]
    async fn a_held_quorum_refutes_a_signature(complete: bool) {
        let mut lock = mainnet_fixture_is_lock();
        let engine = if complete {
            TestEngine::mainnet_fixture()
        } else {
            let (engine, cycle_hash) = partial_mainnet_cycle().await;
            lock.cyclehash = cycle_hash;
            engine
        };
        let cycle = engine.rotated_quorums_of_cycle(&lock.cyclehash).unwrap();
        assert!(cycle.contains_key(&23));
        let validator = InstantLockValidator::from_engine(&engine, &lock).unwrap();
        if complete {
            validator.validate(&lock).unwrap();
        }
        lock.signature = BLSSignature::from([1; 96]);
        assert!(matches!(
            validator.validate(&lock),
            Err(InstantLockValidationError::InvalidSignature(_))
        ));
    }

    #[test]
    fn a_lock_verifies_against_the_quorum_its_request_id_selects() {
        let engine = TestEngine::mainnet_fixture();
        let lock = mainnet_fixture_is_lock();
        let validator = InstantLockValidator::from_engine(&engine, &lock).unwrap();

        let request_id = lock.request_id().expect("expected to make request id");
        assert_eq!(
            request_id.as_byte_array().to_lower_hex_string(),
            "481ca36cf80fde8fda333915e33c27014dad65fa9f3b54bc4d8bc45be7c81ddf"
        );
        let quorum_hash = QuorumHash::from_slice(
            hex_conservative::decode_to_vec(
                "00000000000000197368b224f2f01031991dd07aad0b43b2293a51fce8853ba0",
            )
            .expect("expected bytes")
            .as_slice(),
        )
        .expect("expected quorum hash")
        .reverse();
        let (quorum, _, index) = validator.signing_quorum(&lock).expect("expected to get quorum");
        assert_eq!(index, 23);
        assert_eq!(quorum.quorum_entry.quorum_hash, quorum_hash);
        let sign_id =
            lock.sign_id(LLMQType::Llmqtype60_75, quorum_hash, None).expect("expected sign id");
        assert_eq!(
            sign_id.as_byte_array().to_lower_hex_string(),
            "6fcbf58004b118d865a448bf89d9299c64d4ecedd754dabec655090224de91cd"
        );
        validator.validate(&lock).expect("expected to verify is lock");
    }
}
