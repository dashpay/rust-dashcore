//! The quorum manager's overloads without a chain, for the checks that read a quorum's key and
//! nothing else: a pooled or templated asset unlock's.

use std::sync::{Arc, Mutex, PoisonError};

use dash_consensus::BlockId;
use dash_consensus::primitives::P2pCommitment;
use dash_dml::blockprocessor::BlockLookup;
use dash_dml::specialtx::quorum::{
    MAX_QUORUM_SCAN, QuorumKey, QuorumLookup, QuorumScan, SeamError,
};
use dash_dml::{NodeMemberError, StoreError};
use dash_evo::EffectSink;
use dash_evo::llmq::{
    LlmqCtx, LlmqError, MemberError, MinedCommitmentReader, QuorumMaterializer, ScanCacheStore,
    ScanEntry, ScanOverload, scan_quorums,
};
use dash_params::LlmqType;
use dash_pkc::bls::BlsLazyPk;
use dash_primitives::{BlockHash, QuorumHash};

/// `GetQuorum(type, quorumHash)` and `ScanQuorums(type, pindexStart, n)`, answered from the
/// commitments mined on V's active chain (`HasQuorum` → `HasMinedCommitment`, the active-chain
/// overload, `llmq/blockprocessor.cpp:644-648`). The key a check reads is the commitment's
/// `quorumPublicKey`, so no quorum's members are built, and the scans go to `scans` in place of
/// Core's `scanQuorumsCache`: a repeated scan holds the quorums a fresh one from the same store
/// block does, though a scan that found fewer than it asked for may list one twice.
// Core: llmq/quorumsman.cpp:72-78, :164-169, :179-295, :491-546 at v24.0.0
#[derive(Clone, Copy)]
pub struct MinedQuorums<'a, 'c> {
    pub ctx: &'a LlmqCtx<'c, StoreError>,
    pub mined: &'a dyn MinedCommitmentReader<Error = StoreError>,
    /// `LookupBlockIndex`: any known header.
    pub index: &'a dyn BlockLookup,
    pub tip: BlockId,
    pub scans: &'a LastScan,
}

/// The latest scan [`MinedQuorums`] made, under its type and store block, whose hash fixes the
/// answer as long as the reading view holds every mined row of that block's ancestry, as V's does
/// for a block of its active chain. One is enough: only asset unlocks scan, all of one type, and
/// all but expired ones from the tip.
#[derive(Default)]
pub struct LastScan(Mutex<Option<(LlmqType, BlockHash, Vec<MinedQuorum>)>>);

impl ScanCacheStore<MinedQuorum> for &LastScan {
    fn get(&mut self, llmq_type: LlmqType, store: &BlockHash) -> Option<Vec<MinedQuorum>> {
        let last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref().filter(|(t, at, _)| (t, at) == (&llmq_type, store)).map(|(.., q)| q.clone())
    }

    fn insert(&mut self, llmq_type: LlmqType, store: BlockHash, quorums: Vec<MinedQuorum>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((llmq_type, store, quorums));
    }
}

/// An LLMQ computation's error as the store error Core would have thrown: `IsQuorumTypeEnabled`'s
/// throw for an unknown type included (`validation.cpp:6707-6708` at v24.0.0).
pub fn member_store_error(e: LlmqError<StoreError>) -> StoreError {
    match NodeMemberError::from(e) {
        NodeMemberError::Store(e) => e,
        NodeMemberError::UnknownLlmqType(t) => {
            StoreError::inconsistent(format!("a quorum lookup of LLMQ type {t}"))
        }
    }
}

fn seam_error(e: LlmqError<StoreError>) -> SeamError {
    SeamError::Store(member_store_error(e))
}

impl QuorumLookup for MinedQuorums<'_, '_> {
    // Core: llmq/quorumsman.cpp:491-512, :529-546 at v24.0.0
    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        _: &mut dyn EffectSink,
    ) -> Result<Option<QuorumKey>, SeamError> {
        let Some((base, _)) = self.index.lookup(&BlockHash::from(*quorum_hash.as_bytes())) else {
            return Ok(None);
        };
        let quorum =
            QuorumMaterializer::get_quorum(self, llmq_type, base, true).map_err(seam_error)?;
        Ok(quorum.map(|q| {
            let key = q.commitment.bls().quorum_public_key;
            QuorumKey {
                quorum_hash: q.commitment.quorum_hash(),
                public_key: BlsLazyPk::from_value(key.value().clone(), key.scheme()),
            }
        }))
    }

    // Core: llmq/quorumsman.cpp:164-169, :179-295 (`chain == nullptr`) at v24.0.0
    fn scan_quorums(
        &mut self,
        llmq_type: LlmqType,
        at: BlockId,
        n: usize,
        out: &mut QuorumScan,
        _: &mut dyn EffectSink,
    ) -> Result<(), SeamError> {
        if n > MAX_QUORUM_SCAN {
            return Err(SeamError::ScanCapacity);
        }
        out.clear();
        let scanned = scan_quorums(
            self.ctx,
            self.mined,
            &mut &*self.scans,
            &mut self.clone(),
            llmq_type,
            self.tip,
            at,
            n,
            ScanOverload::Cached,
        )
        .map_err(seam_error)?;
        for quorum in &scanned.quorums {
            out.push(quorum.commitment.quorum_hash())?;
        }
        Ok(())
    }
}

/// A quorum as the checks read it: its base and its mined commitment.
#[derive(Clone)]
pub struct MinedQuorum {
    base: BlockId,
    commitment: Arc<P2pCommitment>,
}

impl ScanEntry for MinedQuorum {
    fn base(&self) -> BlockId {
        self.base
    }

    fn quorum_hash(&self) -> QuorumHash {
        self.commitment.quorum_hash()
    }

    fn quorum_index(&self) -> i16 {
        self.commitment.quorum_index().unwrap_or(0)
    }
}

/// `GetQuorum(type, base)`: `nullptr` unless the active chain mined the quorum's commitment
/// (`HasQuorum`, then `BuildQuorumFromCommitment`'s `GetMinedCommitment`).
// Core: llmq/quorumsman.cpp:72-78, :529-546 at v24.0.0
impl QuorumMaterializer for MinedQuorums<'_, '_> {
    type Quorum = MinedQuorum;
    type Error = StoreError;

    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        _populate_cache: bool,
    ) -> Result<Option<MinedQuorum>, LlmqError<StoreError>> {
        let hash = QuorumHash::from(*self.mined.chain().header(base).hash.as_bytes());
        let mined = self.mined.mined_commitment(llmq_type, &hash, self.tip);
        Ok(mined.map_err(MemberError::View)?.map(|(commitment, _)| MinedQuorum {
            base,
            commitment,
        }))
    }
}
