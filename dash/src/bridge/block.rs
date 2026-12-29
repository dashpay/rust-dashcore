//! Block headers and blocks. Nothing here computes a block hash.

use super::BridgeError;
use super::hash::{
    block_hash_from_base, block_hash_to_base, merkle_root_from_base, merkle_root_to_base,
};
use super::transaction::{transaction_from_base, transaction_to_base};
use crate::block::{Block, Header, Version};
use crate::pow::CompactTarget;

/// base-sdk's header, field for field.
pub fn header_to_base(header: &Header) -> dash_primitives::BlockHeader {
    dash_primitives::BlockHeader::new(
        header.version.to_consensus(),
        block_hash_to_base(&header.prev_blockhash),
        merkle_root_to_base(&header.merkle_root),
        header.time,
        header.bits.to_consensus(),
        header.nonce,
    )
}

/// This crate's header, field for field.
pub fn header_from_base(header: &dash_primitives::BlockHeader) -> Header {
    Header {
        version: Version::from_consensus(header.version()),
        prev_blockhash: block_hash_from_base(&header.prev_hash()),
        merkle_root: merkle_root_from_base(&header.merkle_root()),
        time: header.time(),
        bits: CompactTarget::from_consensus(header.bits()),
        nonce: header.nonce(),
    }
}

/// base-sdk's block.
///
/// # Errors
///
/// The error of the first transaction that fails, from [`transaction_to_base`].
pub fn block_to_base(block: &Block) -> Result<dash_primitives::Block, BridgeError> {
    let txs = block.txdata.iter().map(transaction_to_base).collect::<Result<_, _>>()?;
    Ok(dash_primitives::Block::new(header_to_base(&block.header), txs))
}

/// This crate's block.
///
/// # Errors
///
/// The error of the first transaction that fails, from [`transaction_from_base`].
pub fn block_from_base(block: &dash_primitives::Block) -> Result<Block, BridgeError> {
    Ok(Block {
        header: header_from_base(&block.header()),
        txdata: block.transactions().iter().map(transaction_from_base).collect::<Result<_, _>>()?,
    })
}
