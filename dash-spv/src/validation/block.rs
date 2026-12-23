use thiserror::Error;

use crate::types::HashedBlock;
use crate::validation::Validator;

/// Why [`BlockValidator`] refuses a block.
#[derive(Debug, Error)]
pub enum BlockValidationError {
    #[error("Invalid merkle root: {0}")]
    InvalidMerkleRoot(String),
}

/// Validates a block's transactions against its header.
///
/// The block hash covers only the header, so a block with a different
/// transaction list still has the requested hash.
#[derive(Default)]
pub struct BlockValidator {}

impl BlockValidator {
    pub fn new() -> Self {
        Self {}
    }
}

impl Validator<&HashedBlock> for BlockValidator {
    type Error = BlockValidationError;

    fn validate(&self, block: &HashedBlock) -> Result<(), BlockValidationError> {
        // The 64 bytes of two hashes of the merkle tree can be made to read as a transaction. That
        // one is no coinbase, which starts with too many zeros for a hash.
        let has_coinbase = block.block().coinbase().is_some_and(|tx| tx.is_coin_base());
        // Also rejects a repeated txid, see `Block::check_merkle_root`.
        if !has_coinbase || !block.block().check_merkle_root() {
            return Err(BlockValidationError::InvalidMerkleRoot(format!(
                "transactions of block {} are not those its header commits to",
                block.hash()
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use dashcore::consensus::encode::{deserialize, serialize};
    use dashcore::{Address, Block, Network, Transaction};
    use test_case::test_case;

    use super::*;

    fn without_coinbase(block: &mut Block) {
        block.txdata.remove(0);
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        assert!(block.check_merkle_root());
    }

    /// Replaces the transactions with one of 64 bytes, and the root with its hash. A miner who
    /// chooses the transactions of a block can make those bytes the two hashes below its root.
    fn made_of_hashes(block: &mut Block) {
        let mut hashes = [0x11; 64];
        // One input, a script of 13 bytes and no output.
        for (at, byte) in [(0, 1), (1, 0), (2, 0), (3, 0), (4, 1), (41, 13), (59, 0)] {
            hashes[at] = byte;
        }
        block.txdata = vec![deserialize(&hashes).unwrap()];
        assert_eq!(serialize(&block.txdata[0]), hashes);
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        assert!(block.check_merkle_root());
    }

    #[test_case(|_| {}, true; "matching transactions")]
    #[test_case(|b| b.txdata[1].output[0].value = 20, false; "changed transaction")]
    #[test_case(|b| b.txdata.push(b.txdata[2].clone()), false; "repeated txid")]
    #[test_case(without_coinbase, false; "no coinbase")]
    #[test_case(made_of_hashes, false; "a transaction made of two hashes")]
    fn test_block_validation(mutate: fn(&mut Block), valid: bool) {
        let address = Address::dummy(Network::Testnet, 0);
        let mut txdata = vec![Transaction::dummy_coinbase(&address, 50)];
        txdata.extend((0..2).map(|i| Transaction::dummy(&address, i..i + 1, &[10])));
        let mut block = Block::dummy(100, txdata);
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        mutate(&mut block);

        let result = BlockValidator::new().validate(&HashedBlock::from(block));
        if valid {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert!(
                matches!(result, Err(BlockValidationError::InvalidMerkleRoot(_))),
                "{result:?}"
            );
        }
    }
}
