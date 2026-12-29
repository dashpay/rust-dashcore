//! Block headers and blocks, hashed once (SB0 §5.5, DEC-51a, DEC-224).
//!
//! `dash-consensus` computes the hash of every header it holds: [`Header::new`] is its only
//! constructor, so a hash there is always the X11 of the header's own bytes. A header dash-spv
//! receives therefore crosses unhashed ([`header_to_consensus`], [`block_to_consensus`],
//! [`super::messages::headers2_to_consensus`]), is hashed there once, and dash-spv takes its
//! value and hash from the result ([`header_from_consensus`], [`block_from_consensus`]). A
//! header that already comes with a hash ([`HashedBlockHeader`], [`HashedBlock`]: dash-spv's own
//! hashing, storage, any decoder) is hashed again on the way in, and refused if the two differ.

use std::sync::Arc;

use dash_consensus::{core_serialize, decode_tx_exact, Block, Header};
use dash_primitives::BlockHash;
use dashcore::block::Header as CoreHeader;
pub use dashcore::bridge::{
    block_hash_from_base, block_hash_to_base, header_from_base, header_to_base,
};
use dashcore::consensus::serialize;
use dashcore::Block as CoreBlock;

use super::{decode_dashcore, BridgeError};
use crate::types::{HashedBlock, HashedBlockHeader};

/// `dash-consensus`'s header, hashed there: the one X11 this header gets on the way in.
pub fn header_to_consensus(header: &CoreHeader) -> Header {
    Header::new(header_to_base(header))
}

/// [`header_to_consensus`] over a batch, in order.
pub fn headers_to_consensus(headers: &[CoreHeader]) -> Vec<Header> {
    headers.iter().map(header_to_consensus).collect()
}

/// `dash-consensus`'s header for one dash-spv paired with a hash. The header is hashed again,
/// to check the pair at this crossing as well as at storage reads and header-pair decoding.
/// The pair is refused unless the two hashes agree.
///
/// # Errors
///
/// [`BridgeError::WrongHash`] if the hash is not the header's X11.
pub fn hashed_header_to_consensus(header: &HashedBlockHeader) -> Result<Header, BridgeError> {
    let consensus = header_to_consensus(header.header());
    same_hash("header", consensus.hash(), header.hash())?;
    Ok(consensus)
}

fn same_hash(
    kind: &'static str,
    computed: BlockHash,
    given: &dashcore::BlockHash,
) -> Result<(), BridgeError> {
    if computed == block_hash_to_base(given) {
        Ok(())
    } else {
        Err(BridgeError::WrongHash {
            kind,
        })
    }
}

/// A batch of headers for the header chain, made only here (SB12a): each header hashed by
/// `dash-consensus`, and its hash taken from that header, never from the caller. The header
/// task takes nothing else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgedHeaders(Vec<Header>);

impl BridgedHeaders {
    /// dashcore's headers, each hashed once on the way in.
    pub fn from_core(headers: &[CoreHeader]) -> Self {
        Self(headers_to_consensus(headers))
    }

    /// dash-spv's hashed headers, each hashed again.
    ///
    /// # Errors
    ///
    /// [`BridgeError::WrongHash`] for the first pair whose hash is not its header's X11.
    pub fn from_hashed(headers: &[HashedBlockHeader]) -> Result<Self, BridgeError> {
        headers.iter().map(hashed_header_to_consensus).collect::<Result<_, _>>().map(Self)
    }

    /// The headers of a `headers2` message as decoded from the wire, as
    /// [`super::messages::headers2_to_consensus`] hashes them.
    ///
    /// # Errors
    ///
    /// [`BridgeError::ToBase`] if the message does not read, or if an entry leaves off a field no
    /// earlier entry gives, which Core reads as zero.
    pub fn from_headers2(
        message: &dashcore::network::message_headers2::Headers2Message,
    ) -> Result<Self, BridgeError> {
        if !super::messages::is_self_contained(message) {
            return Err(BridgeError::ToBase {
                kind: "headers2",
                reason: "an entry leaves off a field no earlier entry gives".into(),
            });
        }
        super::messages::headers2_to_consensus(message).map(Self)
    }

    /// Headers `dash-consensus` hashed already: nothing is hashed again.
    pub(crate) fn from_consensus(headers: &[Header]) -> Self {
        Self(headers.to_vec())
    }

    pub(crate) fn as_slice(&self) -> &[Header] {
        &self.0
    }

    /// The headers as dashcore's, without their hashes.
    pub(crate) fn to_core(&self) -> Vec<CoreHeader> {
        self.0.iter().map(|h| header_from_base(h.raw())).collect()
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.0.capacity() * size_of::<Header>()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn ends(&self) -> Option<(dash_primitives::BlockHash, dash_primitives::BlockHash)> {
        Some((self.0.first()?.prev_hash(), self.0.last()?.hash()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Core's `CheckHeadersAreContinuous` (`net_processing.cpp:3172-3182`): each header names
    /// the one before it as its parent.
    pub(crate) fn continuous(&self) -> bool {
        self.0.windows(2).all(|w| w[1].prev_hash() == w[0].hash())
    }

    /// dash-chain's batches of at most `n` headers each, in order; none for no headers.
    pub(crate) fn batches(&self, n: usize) -> Vec<dash_chain::HeaderBatch> {
        self.0
            .chunks(n)
            .map(|c| dash_chain::HeaderBatch {
                hashes: c.iter().map(Header::hash).collect(),
                headers: c.to_vec(),
            })
            .collect()
    }
}

/// dash-spv's header for a `dash-consensus` one: it keeps the header's hash.
pub fn header_from_consensus(header: &Header) -> HashedBlockHeader {
    HashedBlockHeader::with_trusted_hash(
        header_from_base(header.raw()),
        block_hash_from_base(&header.hash()),
    )
}

/// [`header_from_consensus`] over a batch, in order.
pub fn headers_from_consensus(headers: &[Header]) -> Vec<HashedBlockHeader> {
    headers.iter().map(header_from_consensus).collect()
}

/// `dash-consensus`'s block: the header is hashed there (once), and each transaction crosses as
/// Core's serialization.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if `dash-consensus` refuses a transaction dashcore wrote.
pub fn block_to_consensus(block: &CoreBlock) -> Result<Block, BridgeError> {
    block_with_header(block, header_to_consensus(&block.header))
}

fn block_with_header(block: &CoreBlock, header: Header) -> Result<Block, BridgeError> {
    let txs = block
        .txdata
        .iter()
        .map(|tx| {
            decode_tx_exact(&serialize(tx)).map(|tx| Arc::new(tx.into_value())).map_err(|e| {
                BridgeError::ToBase {
                    kind: "block",
                    reason: e.to_string(),
                }
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Block::new(header, txs))
}

/// [`block_to_consensus`] for a block dash-spv paired with a hash, refused unless that hash is
/// the header's X11 (as [`hashed_header_to_consensus`]).
///
/// # Errors
///
/// [`BridgeError::WrongHash`] if the hash is not the header's X11, and
/// [`block_to_consensus`]'s errors.
pub fn hashed_block_to_consensus(block: &HashedBlock) -> Result<Block, BridgeError> {
    let header = header_to_consensus(&block.block().header);
    same_hash("block", header.hash(), block.hash())?;
    block_with_header(block.block(), header)
}

/// dash-spv's block for a `dash-consensus` one, which keeps the block's hash.
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses the block `dash-consensus` wrote.
pub fn block_from_consensus(block: &Block) -> Result<HashedBlock, BridgeError> {
    let core = decode_dashcore("block", &core_serialize(block))?;
    Ok(HashedBlock::with_trusted_hash(core, block_hash_from_base(&block.hash())))
}

#[cfg(test)]
mod tests {
    use dashcore::consensus::{deserialize, serialize};

    use super::*;

    /// A real mainnet block, whose hash meets its target.
    fn mainnet_block() -> CoreBlock {
        deserialize(include_bytes!("../../tests/data/bridge/mainnet/block-2089979.bin"))
            .expect("dashcore decodes the block")
    }

    /// The forgery DEC-224 rules out: a header whose own X11 misses its target, paired with a
    /// hash that meets it (the real block's). Storage reads and the header-pair decoder refuse
    /// this pair; the crossing also hashes the header itself and refuses a trusted-hash forgery,
    /// in release builds too.
    #[test]
    fn a_forged_header_hash_pair_is_refused() {
        let block = mainnet_block();
        let real = block.block_hash();
        let mut forged = block.header;
        forged.nonce = forged.nonce.wrapping_add(1);
        let target = forged.target();
        assert!(target.is_met_by(real) && !target.is_met_by(forged.block_hash()));

        let stored = HashedBlockHeader::with_trusted_hash(forged, real);
        assert_eq!(
            hashed_header_to_consensus(&stored),
            Err(BridgeError::WrongHash {
                kind: "header"
            })
        );
        // What `dash-consensus` holds for those bytes, PoW's input, is their own hash.
        assert_ne!(header_to_consensus(&forged).hash(), block_hash_to_base(&real));

        let honest = HashedBlockHeader::from(&block.header);
        let consensus = hashed_header_to_consensus(&honest).expect("the real pair crosses");
        assert_eq!(consensus.hash(), block_hash_to_base(&real));
    }

    /// The same forgery for a block: storage's decoder reads the hash first, then the block.
    #[test]
    fn a_forged_block_hash_pair_is_refused() {
        let mut block = mainnet_block();
        let real = block.block_hash();
        block.header.nonce = block.header.nonce.wrapping_add(1);

        let mut bytes = serialize(&real);
        bytes.extend_from_slice(&serialize(&block));
        let stored: HashedBlock = deserialize(&bytes).expect("a stored block decodes");
        assert_eq!(stored.hash(), &real);
        assert!(matches!(
            hashed_block_to_consensus(&stored),
            Err(BridgeError::WrongHash {
                kind: "block"
            })
        ));
        let consensus = block_to_consensus(&block).expect("the block itself crosses");
        assert_ne!(consensus.hash(), block_hash_to_base(&real));
    }
}
