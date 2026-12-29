use dash_consensus::hash::sha256d;
use dash_consensus::primitives::{Block, core_serialize, header_bytes};

use super::{ProofError, ProofHeader, require};

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    sha256d(&buf)
}

// Core: v24.0.7 src/llmq/quorumproofdata.h:15-22
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofMerklePath {
    pub index: u32,
    pub count: u32,
    pub siblings: Vec<[u8; 32]>,
}

impl ProofMerklePath {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:257-271
    pub fn verify(&self, mut leaf: [u8; 32], root: [u8; 32]) -> bool {
        let (mut width, mut position) = (self.count, self.index);
        if width == 0 || width > 100_000 || position >= width || self.siblings.len() > 17 {
            return false;
        }
        for &sibling in &self.siblings {
            if width <= 1 || (sibling == leaf) != ((position ^ 1) >= width) {
                return false;
            }
            leaf = match position & 1 {
                0 => hash_pair(&leaf, &sibling),
                _ => hash_pair(&sibling, &leaf),
            };
            position >>= 1;
            width = width / 2 + width % 2;
        }
        width == 1 && position == 0 && leaf == root
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:273-287
    pub fn build(leaves: &[[u8; 32]], mut index: u32) -> Result<Self, ProofError> {
        let count = u32::try_from(leaves.len()).map_err(|_| ProofError("merkle index"))?;
        require(index < count, "merkle index")?;
        let mut path = Self {
            index,
            count,
            siblings: Vec::new(),
        };
        let mut layer = leaves.to_vec();
        while layer.len() > 1 {
            path.siblings.push(layer[((index ^ 1) as usize).min(layer.len() - 1)]);
            if layer.len() & 1 != 0 {
                layer.push(layer[layer.len() - 1]);
            }
            layer = layer.as_chunks::<2>().0.iter().map(|[a, b]| hash_pair(a, b)).collect();
            index >>= 1;
        }
        require(path.verify(leaves[path.index as usize], layer[0]), "mutated merkle tree")?;
        Ok(path)
    }
}

// Core: v24.0.7 src/llmq/quorumproofdata.h:24-30
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofTransaction {
    pub transaction: Vec<u8>,
    pub path: ProofMerklePath,
}

impl ProofTransaction {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:289-292
    pub fn verify(&self, header: &ProofHeader) -> bool {
        self.transaction.len() != 64
            && self.transaction.len() <= 100_000
            && self.path.verify(sha256d(&self.transaction), header.hash_merkle_root())
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:294-303
    pub fn build(block: &Block, index: u32) -> Result<Self, ProofError> {
        let txs = block.txs();
        require((index as usize) < txs.len(), "transaction index")?;
        let leaves: Vec<[u8; 32]> = txs.iter().map(|tx| *tx.txid().as_bytes()).collect();
        let proof = Self {
            transaction: core_serialize(txs[index as usize].as_ref()),
            path: ProofMerklePath::build(&leaves, index)?,
        };
        let header = ProofHeader(header_bytes(block.header().raw()));
        require(proof.verify(&header), "transaction root mismatch")?;
        Ok(proof)
    }
}
