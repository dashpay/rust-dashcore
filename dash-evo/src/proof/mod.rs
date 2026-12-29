//! Quorum proof chain wire format (`DASHNC02`), `ProofMerklePath` and `ProofTransaction`.

mod build;
mod codec;
mod memo;
mod parse;
mod path;
mod verify;

#[cfg(test)]
mod build_chain_tests;
#[cfg(test)]
mod build_tests;
#[cfg(test)]
mod codec_tests;
#[cfg(test)]
mod memo_tests;
#[cfg(test)]
mod parse_tests;
#[cfg(test)]
mod path_tests;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod verify_tests;

use std::fmt;

use dash_consensus::hash::x11;
use dash_consensus::primitives::P2pCommitment;
use dash_params::LlmqType;
use dash_pkc::bls::core::{BlsVerdict, verify_insecure};
use dash_pkc::bls::{BlsEagerSig, BlsSchemeKind};

use crate::locks::{chainlock_request_id, sign_hash};

pub use build::{
    ChainLockTarget, Generated, MasternodeLeaves, ProofBuildError, ProofSource, QuorumProofBuilder,
    Route,
};
pub use codec::tx_decode_error_text;
pub use memo::ProofMemos;
pub(crate) use memo::{memo_key, memoized};
pub use parse::{
    CoinbasePayload, MiningPayload, coinbase, parse_coinbase_payload, parse_commitment,
    parse_mining_payload, parse_transaction,
};
pub use path::{ProofMerklePath, ProofTransaction};

// Core: v24.0.7 src/llmq/quorumproofdata.h:12-14
pub const MAX_PROOF_BYTES: usize = 1024 * 1024;
pub const MAX_PROOF_CERTIFICATES: usize = 4096;
pub const MAX_PROOF_HEADERS: usize = 4096;

// Core: v24.0.7 src/llmq/quorumproofs.cpp:63-66; src/streams.h:287; src/bls/bls.h:196
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofError(&'static str);

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ProofError {}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:63-66
fn require(condition: bool, message: &'static str) -> Result<(), ProofError> {
    condition.then_some(()).ok_or(ProofError(message))
}

// Core: v24.0.7 src/primitives/block.h:24-68 CBlockHeader (80 bytes)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofHeader(pub [u8; 80]);

impl ProofHeader {
    // Core: v24.0.7 src/primitives/block.h:57; src/primitives/block.cpp:16-27
    pub fn hash(&self) -> [u8; 32] {
        x11(&self.0)
    }

    pub fn hash_prev_block(&self) -> [u8; 32] {
        std::array::from_fn(|i| self.0[4 + i])
    }

    pub fn hash_merkle_root(&self) -> [u8; 32] {
        std::array::from_fn(|i| self.0[36 + i])
    }
}

// Core: v24.0.7 src/llmq/quorumproofs.h:20-30
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProofState {
    pub network: u8,
    pub height: u32,
    pub block_hash: [u8; 32],
    pub masternode_root: [u8; 32],
    pub quorum_root: [u8; 32],
}

// Core: v24.0.7 src/llmq/quorumproofs.h:31-36
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofCertificate {
    pub height: u32,
    pub header: ProofHeader,
    pub signature: BlsEagerSig,
}

impl ProofCertificate {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:304-323
    pub fn verify(&self, signer: &P2pCommitment, minimum: u32, kind: LlmqType) -> bool {
        self.verify_with(signer, minimum, kind, None)
    }

    /// [`ProofCertificate::verify`], without the pairing when these exact inputs verified before.
    pub(crate) fn verify_with(
        &self,
        signer: &P2pCommitment,
        minimum: u32,
        kind: LlmqType,
        memos: Option<&ProofMemos>,
    ) -> bool {
        if self.height <= minimum
            || self.height > i32::MAX as u32
            || signer.llmq_type() != kind
            || !self.signature.is_valid()
        {
            return false;
        }
        let id = chainlock_request_id(self.height as i32);
        let hash = sign_hash(kind, &signer.quorum_hash(), &id, &self.header.hash());
        let pk = &signer.bls().quorum_public_key;
        let check = || {
            let verdict =
                verify_insecure(self.signature.value(), pk.value(), &hash, BlsSchemeKind::Basic);
            (verdict == BlsVerdict::Valid).then_some(()).ok_or(())
        };
        let key = || {
            let sig = self.signature.to_bytes(BlsSchemeKind::Basic);
            memo_key(&[&hash, &pk.to_bytes(BlsSchemeKind::Basic), &sig])
        };
        memoized(memos, |m| &m.verified, key, check).is_ok()
    }
}

// Core: v24.0.7 src/llmq/quorumproofs.h:37-41
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofLink {
    pub certificate: ProofCertificate,
    pub mining: ProofTransaction,
    pub ancestors: Vec<ProofHeader>,
}

// Core: v24.0.7 src/llmq/quorumproofs.h:42-52
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumProofChain {
    pub anchor: ProofState,
    pub seed: Vec<u8>,
    pub seed_path: ProofMerklePath,
    pub links: Vec<ProofLink>,
    pub target: ProofCertificate,
    pub coinbase: ProofTransaction,
}

// Core: v24.0.7 src/llmq/quorumproofs.h:53-57
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofProjection {
    pub kind: u8,
    pub leaf: Vec<u8>,
    pub path: ProofMerklePath,
}
