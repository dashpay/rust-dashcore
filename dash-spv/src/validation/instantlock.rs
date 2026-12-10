use std::collections::{BTreeMap, HashSet};

use dashcore::bls_sig_utils::BlsScheme;
use dashcore::constants::MAX_BLOCK_SIZE;
use dashcore::hash_types::CycleHash;
use dashcore::prelude::CoreBlockHeight;
use dashcore::sml::llmq_type::network::NetworkLLMQExt;
use dashcore::sml::message_verification_error::MessageVerificationError;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::{InstantLock, Network, QuorumSigningRequestId, Transaction, Txid};

use crate::error::{StorageError, StorageResult, ValidationError, ValidationResult};
use crate::sml_engine::MasternodeListEngine;
use crate::storage::BlockHeaderStorage;
use crate::validation::Validator;

/// An InstantLock verified against the client's quorum state, valid only in this process.
/// Obtain it from `DashSpvClient::verify_instant_lock` or `SyncEvent::InstantLockReceived`;
/// a persisted lock is not proof and must be verified again on load.
#[derive(Debug, Clone)]
pub struct VerifiedInstantLock {
    instant_lock: InstantLock,
    network: Network,
}

#[cfg(test)]
impl VerifiedInstantLock {
    /// Evidence for `instant_lock` without authenticating it, for unit tests of its consumers.
    pub(crate) fn assume_verified(instant_lock: InstantLock) -> Self {
        Self {
            instant_lock,
            network: Network::Testnet,
        }
    }
}

/// A stored or received InstantLock failed authentication.
#[derive(Debug, thiserror::Error)]
pub enum InstantLockVerificationError {
    /// The lock's fields are malformed.
    #[error("malformed InstantLock: {0}")]
    Malformed(#[source] ValidationError),
    /// The lock is not signed by the selected quorum.
    #[error("InstantLock authentication failed: {0}")]
    InvalidSignature(#[source] ValidationError),
    /// The header chain could not be read to check the lock's cycle. The lock may still be valid.
    #[error("cannot read the header chain to check the InstantLock cycle: {0}")]
    HeaderStorage(#[source] StorageError),
}

impl VerifiedInstantLock {
    /// The authenticated lock, including its signed inputs.
    pub fn instant_lock(&self) -> &InstantLock {
        &self.instant_lock
    }

    /// The network of the client whose quorum state authenticated this lock.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The transaction ID covered by the quorum signature.
    pub fn txid(&self) -> Txid {
        self.instant_lock.txid
    }

    /// Binds the evidence to the wallet's network, the complete transaction and the ordered
    /// inputs its lock carries, see [`InstantLock::lock_inputs`].
    ///
    /// No wallet arithmetic or transaction consensus validation is performed.
    pub fn matches_transaction(&self, network: Network, transaction: &Transaction) -> bool {
        self.network == network
            && self.txid() == transaction.txid()
            && self.instant_lock.inputs == InstantLock::lock_inputs(transaction)
    }

    /// Authenticates a lock, or returns `None` while the engine lacks the quorum data to decide.
    /// Fails for a malformed lock, a held `cyclehash` block that starts no DKG cycle, a signature
    /// the held quorum of its cycle refutes, or unreadable headers.
    pub(crate) async fn verify<H: BlockHeaderStorage>(
        instant_lock: &InstantLock,
        network: Network,
        engine: Option<&MasternodeListEngine<H>>,
    ) -> Result<Option<Self>, InstantLockVerificationError> {
        InstantLockStructureValidator
            .validate(instant_lock)
            .map_err(InstantLockVerificationError::Malformed)?;
        let cycle = match engine {
            Some(engine) => InstantLockCycleValidator::of(instant_lock, engine)
                .await
                .map_err(InstantLockVerificationError::HeaderStorage)?,
            None => InstantLockCycleValidator::new(None, network),
        };
        // The header chain may lag behind the lock, so a block it does not hold yet proves nothing.
        if cycle.cycle_height.is_some() || instant_lock.cyclehash == CycleHash::all_zeros() {
            cycle.validate(instant_lock).map_err(InstantLockVerificationError::Malformed)?;
        }
        match engine {
            Some(engine) => Self::verify_well_formed(instant_lock, engine),
            None => Ok(None),
        }
    }

    /// [`verify`](Self::verify) for a lock that already passed [`InstantLockStructureValidator`]
    /// and [`InstantLockCycleValidator`].
    pub(crate) fn verify_well_formed<H: BlockHeaderStorage>(
        instant_lock: &InstantLock,
        engine: &MasternodeListEngine<H>,
    ) -> Result<Option<Self>, InstantLockVerificationError> {
        let Some(cycle) = engine.rotated_quorums_of_cycle(&instant_lock.cyclehash) else {
            return Ok(None);
        };
        match InstantLockValidator::new(cycle).validate(instant_lock) {
            Ok(()) => Ok(Some(Self {
                instant_lock: instant_lock.clone(),
                network: engine.network(),
            })),
            Err(ValidationError::MissingQuorumData) => Ok(None),
            Err(e) => Err(InstantLockVerificationError::InvalidSignature(e)),
        }
    }
}

/// Rejects malformed InstantLocks. Needs no quorum data, so it runs before a
/// lock is looked up, queued or cached.
///
/// A malformed lock fails with [`ValidationError::InvalidInstantLock`].
pub struct InstantLockStructureValidator;

impl InstantLockStructureValidator {
    /// The most inputs a valid InstantLock can carry, as Dash Core caps them.
    /// Its transaction fits in a block, and every input takes at least 41 bytes.
    pub const MAX_INPUTS: usize = MAX_BLOCK_SIZE as usize / 41;
}

impl Validator<&InstantLock> for InstantLockStructureValidator {
    fn validate(&self, instant_lock: &InstantLock) -> ValidationResult<()> {
        if instant_lock.txid == dashcore::Txid::all_zeros() {
            return Err(ValidationError::InvalidInstantLock(
                "InstantLock transaction ID cannot be zero".to_string(),
            ));
        }

        if instant_lock.signature.is_zeroed() {
            return Err(ValidationError::InvalidInstantLock(
                "InstantLock signature cannot be zero".to_string(),
            ));
        }

        if instant_lock.inputs.is_empty() {
            return Err(ValidationError::InvalidInstantLock(
                "InstantLock must have at least one input".to_string(),
            ));
        }

        if instant_lock.inputs.len() > Self::MAX_INPUTS {
            return Err(ValidationError::InvalidInstantLock(format!(
                "InstantLock has more than {} inputs",
                Self::MAX_INPUTS
            )));
        }

        let mut seen = HashSet::with_capacity(instant_lock.inputs.len());
        if let Some(idx) = instant_lock.inputs.iter().position(|input| !seen.insert(input)) {
            return Err(ValidationError::InvalidInstantLock(format!(
                "InstantLock input {idx} repeats an earlier input"
            )));
        }

        if let Some(idx) =
            instant_lock.inputs.iter().position(|input| input.txid == dashcore::Txid::all_zeros())
        {
            return Err(ValidationError::InvalidInstantLock(format!(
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
    pub fn new(cycle_height: Option<CoreBlockHeight>, network: Network) -> Self {
        Self {
            cycle_height,
            network,
        }
    }

    /// A validator for `instant_lock`'s cycle block in `engine`'s header chain.
    /// Fails when the header storage cannot be read.
    pub(crate) async fn of<H: BlockHeaderStorage>(
        instant_lock: &InstantLock,
        engine: &MasternodeListEngine<H>,
    ) -> StorageResult<Self> {
        // `height_of` reads the all-zero hash as genesis, which no lock names.
        let cycle_height = if instant_lock.cyclehash == CycleHash::all_zeros() {
            None
        } else {
            engine.height_of(&instant_lock.cyclehash).await?
        };
        Ok(Self::new(cycle_height, engine.network()))
    }
}

impl Validator<&InstantLock> for InstantLockCycleValidator {
    fn validate(&self, instant_lock: &InstantLock) -> ValidationResult<()> {
        let Some(height) = self.cycle_height else {
            return Err(ValidationError::InvalidInstantLock(format!(
                "InstantLock cycle {} is not a known block",
                instant_lock.cyclehash
            )));
        };

        if self.network.isd_llmq_type().get_cycle_base_height(height) != height {
            return Err(ValidationError::InvalidInstantLock(format!(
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
pub struct InstantLockValidator<'a> {
    /// The rotated quorums of the lock's cycle, by quorum index.
    cycle_quorums: &'a BTreeMap<u16, QualifiedQuorumEntry>,
}

impl Validator<&InstantLock> for InstantLockValidator<'_> {
    fn validate(&self, instant_lock: &InstantLock) -> ValidationResult<()> {
        match self.validate_signature(instant_lock) {
            Ok(()) => Ok(()),
            Err(
                MessageVerificationError::CycleHashNotPresent(_)
                | MessageVerificationError::QuorumIndexNotFound(..),
            ) => Err(ValidationError::MissingQuorumData),
            Err(error) => Err(ValidationError::InvalidSignature(format!(
                "InstantLock BLS signature verification failed: {error}"
            ))),
        }
    }
}

impl<'a> InstantLockValidator<'a> {
    pub(crate) fn new(cycle_quorums: &'a BTreeMap<u16, QualifiedQuorumEntry>) -> Self {
        Self {
            cycle_quorums,
        }
    }

    /// The quorum of the cycle that signs the lock (DIP-24), with the lock's
    /// request id and the quorum index it selects.
    fn signing_quorum(
        &self,
        instant_lock: &InstantLock,
    ) -> Result<(&'a QualifiedQuorumEntry, QuorumSigningRequestId, u16), MessageVerificationError>
    {
        let cycle_hash = instant_lock.cyclehash;
        let quorums = self.cycle_quorums;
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
            Ok(()) => tracing::trace!(
                "IS lock {} verified by quorum {quorum_hash} (index {quorum_index})",
                instant_lock.txid
            ),
            Err(e) => tracing::debug!(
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
    use dashcore::{Address, BlockHash, OutPoint, QuorumHash, ScriptBuf, TxIn, TxOut};
    use hex_conservative::DisplayHex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use test_case::test_case;
    use tokio::sync::RwLock;

    #[tokio::test]
    async fn should_authenticate_stored_lock_only_with_available_cycle() {
        let engine = TestEngine::mainnet_fixture();
        let lock = mainnet_fixture_is_lock();
        assert!(VerifiedInstantLock::verify::<MockHeaderStorage>(&lock, Network::Mainnet, None)
            .await
            .unwrap()
            .is_none());
        let empty = TestEngine::empty(Network::Mainnet);
        assert!(VerifiedInstantLock::verify(&lock, Network::Mainnet, Some(&empty))
            .await
            .unwrap()
            .is_none());
        let verified = VerifiedInstantLock::verify(&lock, Network::Mainnet, Some(&engine))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(verified.txid(), lock.txid);
        assert_eq!(verified.instant_lock(), &lock);
        let mut zero_cycle = lock.clone();
        zero_cycle.cyclehash = BlockHash::all_zeros();
        assert!(matches!(
            VerifiedInstantLock::verify(&zero_cycle, Network::Mainnet, Some(&engine)).await,
            Err(InstantLockVerificationError::Malformed(_))
        ));
        assert!(matches!(
            VerifiedInstantLock::verify::<MockHeaderStorage>(&zero_cycle, Network::Mainnet, None)
                .await,
            Err(InstantLockVerificationError::Malformed(_))
        ));
        let mut inside_cycle = lock.clone();
        let cycle_height = engine.height_of(&lock.cyclehash).await.unwrap().unwrap();
        inside_cycle.cyclehash = engine.block_hash_at(cycle_height + 1).unwrap();
        assert!(matches!(
            VerifiedInstantLock::verify(&inside_cycle, Network::Mainnet, Some(&engine)).await,
            Err(InstantLockVerificationError::Malformed(_))
        ));
        let mut unknown_cycle = lock.clone();
        unknown_cycle.cyclehash = BlockHash::from_byte_array([9; 32]);
        assert!(VerifiedInstantLock::verify(&unknown_cycle, Network::Mainnet, Some(&engine))
            .await
            .unwrap()
            .is_none());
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
            VerifiedInstantLock::verify(&lock, Network::Mainnet, Some(&unreadable)).await,
            Err(InstantLockVerificationError::HeaderStorage(_))
        ));
        let mut invalid = lock.clone();
        invalid.txid = Txid::from_byte_array([7; 32]);
        assert!(matches!(
            VerifiedInstantLock::verify(&invalid, Network::Mainnet, Some(&engine)).await,
            Err(InstantLockVerificationError::InvalidSignature(_))
        ));
        let mut changed_input = lock.clone();
        changed_input.inputs[0].vout += 1;
        assert!(matches!(
            VerifiedInstantLock::verify(&changed_input, Network::Mainnet, Some(&engine)).await,
            Err(InstantLockVerificationError::InvalidSignature(_))
        ));
        let mut changed_signature = lock.clone();
        changed_signature.signature = BLSSignature::from([1; 96]);
        assert!(matches!(
            VerifiedInstantLock::verify(&changed_signature, Network::Mainnet, Some(&engine)).await,
            Err(InstantLockVerificationError::InvalidSignature(_))
        ));
        let mut malformed = lock;
        malformed.inputs.clear();
        assert!(matches!(
            VerifiedInstantLock::verify(&malformed, Network::Mainnet, Some(&empty)).await,
            Err(InstantLockVerificationError::Malformed(_))
        ));
    }

    #[test]
    fn should_bind_verified_evidence_without_wallet_arithmetic() {
        let transaction = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: u64::MAX,
                    script_pubkey: ScriptBuf::new(),
                };
                2
            ],
            special_transaction_payload: None,
        };
        // This unit tests binding only; authentication is exercised with the signed fixture.
        let mut lock = mainnet_fixture_is_lock();
        lock.txid = transaction.txid();
        lock.inputs = InstantLock::lock_inputs(&transaction);
        let verified = VerifiedInstantLock {
            instant_lock: lock,
            network: Network::Mainnet,
        };
        assert!(verified.matches_transaction(Network::Mainnet, &transaction));
        assert!(!verified.matches_transaction(Network::Testnet, &transaction));
        let mut changed = transaction.clone();
        changed.output[0].value -= 1;
        assert!(!verified.matches_transaction(Network::Mainnet, &changed));
        let mut wrong_inputs = verified.clone();
        wrong_inputs.instant_lock.inputs[0].vout += 1;
        assert!(!wrong_inputs.matches_transaction(Network::Mainnet, &transaction));

        let address = Address::dummy(Network::Mainnet, 0);
        let withdrawal = Transaction::dummy_asset_unlock(&address, 7, 1);
        let mut lock = mainnet_fixture_is_lock();
        lock.txid = withdrawal.txid();
        lock.inputs = InstantLock::lock_inputs(&withdrawal);
        let verified = VerifiedInstantLock {
            instant_lock: lock,
            network: Network::Mainnet,
        };
        assert!(verified.matches_transaction(Network::Mainnet, &withdrawal));
    }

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
            Err(ValidationError::InvalidInstantLock(message)) => assert!(message.contains(reason)),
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
        let validator = InstantLockCycleValidator::new(height, network);
        match (validator.validate(&InstantLock::dummy(0..1)), reason) {
            (Ok(()), None) => {}
            (Err(ValidationError::InvalidInstantLock(message)), Some(reason)) => {
                assert!(message.contains(reason))
            }
            (result, reason) => panic!("expected {reason:?}, got {result:?}"),
        }
    }

    async fn partial_mainnet_cycle() -> (TestEngine, BlockHash) {
        let (mut engine, qr_info) = TestEngine::mainnet_qr_info_fixture();
        let cycle_hash = engine.block_hash_at(2518848).unwrap();
        engine.feed_qr_info(qr_info).await.unwrap();
        (engine, cycle_hash)
    }

    #[tokio::test]
    async fn a_lock_without_its_quorum_is_not_refuted() {
        let (engine, cycle_hash) = partial_mainnet_cycle().await;
        let mut lock = mainnet_fixture_is_lock();
        lock.cyclehash = cycle_hash;
        lock.inputs[0].vout = 3;
        let cycle = engine.rotated_quorums_of_cycle(&cycle_hash).unwrap();
        assert!(!cycle.contains_key(&0));
        let validator = InstantLockValidator::new(cycle);
        assert!(matches!(
            validator.signing_quorum(&lock),
            Err(MessageVerificationError::QuorumIndexNotFound(0, hash)) if hash == cycle_hash
        ));
        assert!(matches!(validator.validate(&lock), Err(ValidationError::MissingQuorumData)));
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
        let validator = InstantLockValidator::new(cycle);
        if complete {
            validator.validate(&lock).unwrap();
        }
        lock.signature = BLSSignature::from([1; 96]);
        assert!(matches!(validator.validate(&lock), Err(ValidationError::InvalidSignature(_))));
    }

    #[test]
    fn a_lock_verifies_against_the_quorum_its_request_id_selects() {
        let engine = TestEngine::mainnet_fixture();
        let lock = mainnet_fixture_is_lock();
        let validator =
            InstantLockValidator::new(engine.rotated_quorums_of_cycle(&lock.cyclehash).unwrap());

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
