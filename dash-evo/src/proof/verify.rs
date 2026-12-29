use dash_consensus::hash::sha256d;
use dash_params::LlmqType;

use super::memo::memoized;
use super::parse::{coinbase_with, parse_commitment_with};
use super::{
    MAX_PROOF_CERTIFICATES, MAX_PROOF_HEADERS, ProofError, ProofMemos, ProofState,
    QuorumProofChain, parse_mining_payload, require,
};

impl QuorumProofChain {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:382-418
    pub fn verify(&self, trusted: &ProofState) -> Result<ProofState, ProofError> {
        self.verify_with(trusted, None)
    }

    /// [`QuorumProofChain::verify`] with what earlier requests parsed and verified. Every link,
    /// height, root and path is still checked.
    pub fn verify_with(
        &self,
        trusted: &ProofState,
        memos: Option<&ProofMemos>,
    ) -> Result<ProofState, ProofError> {
        let min_height = if self.anchor.network == 0 {
            1_987_776
        } else {
            905_100
        };
        require(
            self.anchor == *trusted
                && self.anchor.height >= min_height
                && self.anchor.height <= i32::MAX as u32
                && self.anchor.block_hash != [0; 32]
                && self.anchor.quorum_root != [0; 32],
            "untrusted snapshot",
        )?;
        // Core: v24.0.7 src/llmq/quorumproofs.cpp:388
        require(self.anchor.network <= 1, "unsupported proof network")?;
        let kind = if self.anchor.network == 0 {
            LlmqType::Llmq400_60
        } else {
            LlmqType::Llmq50_60
        };
        let mut signer = parse_commitment_with(&self.seed, kind, memos)?;
        require(
            self.seed_path.verify(sha256d(&self.seed), self.anchor.quorum_root),
            "seed membership",
        )?;
        require(self.links.len() < MAX_PROOF_CERTIFICATES, "certificate limit")?;
        let mut height = self.anchor.height;
        let mut remaining = MAX_PROOF_HEADERS;
        for link in &self.links {
            require(
                link.certificate.verify_with(&signer, height, kind, memos),
                "ChainLock signature/height",
            )?;
            require(
                link.ancestors.len() <= remaining
                    && (link.ancestors.len() as u64) < u64::from(link.certificate.height),
                "ancestor budget/height",
            )?;
            remaining -= link.ancestors.len();
            let mut descendant = &link.certificate.header;
            for ancestor in link.ancestors.iter().rev() {
                require(descendant.hash_prev_block() == ancestor.hash(), "ancestor continuity")?;
                descendant = ancestor;
            }
            require(
                link.mining.path.index != 0 && link.mining.verify(descendant),
                "mining inclusion",
            )?;
            let mining = memoized(
                memos,
                |m| &m.mining_payloads,
                || sha256d(&link.mining.transaction),
                || parse_mining_payload(&link.mining.transaction),
            )?;
            require(mining.envelope_ok, "quorum transaction envelope")?;
            require(
                mining.payload_ok
                    && mining.version == 1
                    && u64::from(mining.height)
                        == u64::from(link.certificate.height) - link.ancestors.len() as u64,
                "quorum mining height",
            )?;
            let next = parse_commitment_with(&mining.commitment, kind, memos)?;
            require(next.quorum_hash() != signer.quorum_hash(), "redundant signer")?;
            signer = next;
            height = link.certificate.height;
        }
        require(
            self.target.verify_with(&signer, height, kind, memos),
            "final ChainLock signature/height",
        )?;
        let cb = coinbase_with(&self.coinbase, &self.target, memos)?;
        Ok(ProofState {
            network: self.anchor.network,
            height: self.target.height,
            block_hash: self.target.header.hash(),
            masternode_root: cb.merkle_root_mn_list,
            quorum_root: cb.merkle_root_quorums,
        })
    }
}
