use dash_consensus::hash::sha256d;
use dash_consensus::primitives::{
    CodecError, DecodeError, DecodeErrorKind, MAX_SIZE, ReadErrorKind, read_compact_size,
};
use dash_pkc::bls::{BlsEagerSig, BlsSchemeKind, BlsSchemeSource};

use super::*;

// Core: v24.0.7 src/llmq/quorumproofs.cpp:32; src/streams.h:287; src/bls/bls.h:196;
// src/serialize.h:304-321, :461, :474
const PROOF_MAGIC: [u8; 8] = *b"DASHNC02";
const END_OF_DATA: ProofError = ProofError("DataStream::read(): end of data: iostream error");
const MALLEABLE_BLS: ProofError = ProofError("malleable BLS object: iostream error");
const NON_CANONICAL_COMPACT_SIZE: ProofError =
    ProofError("non-canonical ReadCompactSize(): iostream error");
const COMPACT_SIZE_TOO_LARGE: ProofError =
    ProofError("ReadCompactSize(): size too large: iostream error");

// Core: v24.0.7 src/llmq/commitment.h:95-115; src/serialize.h:451-462
fn bitset_exceeds_remaining(mut buf: &[u8]) -> bool {
    let Ok(ver) = read_array::<2>(&mut buf).map(u16::from_le_bytes) else {
        return false;
    };
    if take(&mut buf, 33 + 2 * usize::from(matches!(ver, 2 | 4))).is_err() {
        return false;
    }
    for _ in 0..2 {
        let Ok(bits) = read_compact_size(&mut buf, true) else {
            return false;
        };
        if take(&mut buf, (bits as usize).div_ceil(8)).is_err() {
            return true;
        }
    }
    false
}

// Core: v24.0.7 src/serialize.h:801-817 UnserializeVectorContents; src/primitives/transaction.h:70, :161,
// :199, :361-372; src/script/script.h:420
fn tx_compact_size_fault(mut buf: &[u8]) -> Result<(), ReadErrorKind> {
    let eof = |_| ReadErrorKind::EndOfData;
    take(&mut buf, 4).map_err(eof)?;
    for (before, after) in [(36, 4), (8, 0)] {
        for _ in 0..read_compact_size(&mut buf, true)? {
            take(&mut buf, before).map_err(eof)?;
            let script = read_compact_size(&mut buf, true)? as usize;
            take(&mut buf, script + after).map_err(eof)?;
        }
    }
    Ok(())
}

/// Core's `e.what()` for the exception its deserializer throws where `decode_tx` of `bytes`
/// failed with `err`.
pub fn tx_decode_error_text(err: DecodeError, bytes: &[u8]) -> &'static str {
    map_tx_decode_error(err, bytes).0
}

pub(super) fn map_tx_decode_error(err: DecodeError, bytes: &[u8]) -> ProofError {
    match err.kind {
        DecodeErrorKind::Codec(CodecError::Eof {
            ..
        }) => match tx_compact_size_fault(bytes) {
            Err(ReadErrorKind::NonCanonicalCompactSize) => NON_CANONICAL_COMPACT_SIZE,
            Err(ReadErrorKind::CompactSizeTooLarge) => COMPACT_SIZE_TOO_LARGE,
            _ => END_OF_DATA,
        },
        DecodeErrorKind::Codec(e) => map_codec_error(e, None),
        DecodeErrorKind::TrailingBytes {
            ..
        } => ProofError("trailing transaction data"),
    }
}

pub(super) fn map_codec_error(err: CodecError, commitment: Option<&[u8]>) -> ProofError {
    match err {
        CodecError::NonMinimalCompactSize {
            ..
        } => NON_CANONICAL_COMPACT_SIZE,
        CodecError::CompactSizeExceedsLimit {
            limit: MAX_SIZE,
            ..
        } => COMPACT_SIZE_TOO_LARGE,
        CodecError::Eof {
            ..
        }
        | CodecError::CompactSizeExceedsLimit {
            ..
        } if commitment.is_some_and(bitset_exceeds_remaining) => {
            ProofError("ReadFixedBitSet(): declared size exceeds remaining bytes: iostream error")
        }
        CodecError::Eof {
            ..
        }
        | CodecError::CompactSizeExceedsLimit {
            ..
        } => END_OF_DATA,
        CodecError::MalleableBls => MALLEABLE_BLS,
        CodecError::InvalidValue {
            ..
        } if commitment.is_some() => ProofError("Out-of-range bits set: iostream error"),
        // No remaining CodecError kind reaches this arm at the pinned base-sdk revision.
        _ => END_OF_DATA,
    }
}

// Core: v24.0.7 src/streams.h:280-290
fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], ProofError> {
    let (head, tail) = buf.split_at_checked(n).ok_or(END_OF_DATA)?;
    *buf = tail;
    Ok(head)
}

fn read_array<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], ProofError> {
    let (head, tail) = buf.split_first_chunk::<N>().ok_or(END_OF_DATA)?;
    *buf = tail;
    Ok(*head)
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:68-73
fn write_blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ProofError> {
    require(bytes.len() <= MAX_PROOF_BYTES, "proof blob limit")?;
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:75-83
fn read_blob(buf: &mut &[u8], limit: usize) -> Result<Vec<u8>, ProofError> {
    let size = u32::from_le_bytes(read_array(buf)?) as usize;
    require(size <= limit && size <= buf.len(), "proof blob length")?;
    Ok(take(buf, size)?.to_vec())
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:85-90
fn write_path(out: &mut Vec<u8>, path: &ProofMerklePath) -> Result<(), ProofError> {
    require(path.siblings.len() <= 17, "proof path limit")?;
    out.extend_from_slice(&path.index.to_le_bytes());
    out.extend_from_slice(&path.count.to_le_bytes());
    out.push(path.siblings.len() as u8);
    path.siblings.iter().for_each(|h| out.extend_from_slice(h));
    Ok(())
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:92-101
fn read_path(buf: &mut &[u8]) -> Result<ProofMerklePath, ProofError> {
    let index = u32::from_le_bytes(read_array(buf)?);
    let count = u32::from_le_bytes(read_array(buf)?);
    let size = usize::from(read_array::<1>(buf)?[0]);
    require(size <= 17 && size * 32 <= buf.len(), "proof path length")?;
    Ok(ProofMerklePath {
        index,
        count,
        siblings: (0..size).map(|_| read_array(buf)).collect::<Result<_, _>>()?,
    })
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:103-108
fn write_transaction(out: &mut Vec<u8>, tx: &ProofTransaction) -> Result<(), ProofError> {
    require(tx.transaction.len() <= 100_000, "proof transaction limit")?;
    write_blob(out, &tx.transaction)?;
    write_path(out, &tx.path)
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:110-116
fn read_transaction(buf: &mut &[u8]) -> Result<ProofTransaction, ProofError> {
    Ok(ProofTransaction {
        transaction: read_blob(buf, 100_000)?,
        path: read_path(buf)?,
    })
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:118-122; src/bls/bls.h:133-138, :170-175
fn write_certificate(out: &mut Vec<u8>, cert: &ProofCertificate) {
    out.extend_from_slice(&cert.height.to_le_bytes());
    out.extend_from_slice(&cert.header.0);
    out.extend_from_slice(&cert.signature.to_bytes(BlsSchemeKind::Basic));
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:124-130; src/bls/bls.h:184-204
fn read_certificate(buf: &mut &[u8]) -> Result<ProofCertificate, ProofError> {
    Ok(ProofCertificate {
        height: u32::from_le_bytes(read_array(buf)?),
        header: ProofHeader(read_array(buf)?),
        signature: BlsEagerSig::decode(
            &read_array::<96>(buf)?,
            BlsSchemeSource::Version(BlsSchemeKind::Basic),
        )
        .map_err(|_| MALLEABLE_BLS)?,
    })
}

impl QuorumProofChain {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:324-347; src/llmq/quorumproofs.h:20-30
    pub fn encode(&self) -> Result<Vec<u8>, ProofError> {
        require(self.links.len() < MAX_PROOF_CERTIFICATES, "certificate limit")?;
        let mut out = Vec::new();
        out.extend_from_slice(&PROOF_MAGIC);
        out.push(self.anchor.network);
        out.extend_from_slice(&self.anchor.height.to_le_bytes());
        out.extend_from_slice(&self.anchor.block_hash);
        out.extend_from_slice(&self.anchor.masternode_root);
        out.extend_from_slice(&self.anchor.quorum_root);
        write_blob(&mut out, &self.seed)?;
        write_path(&mut out, &self.seed_path)?;
        out.extend_from_slice(&(self.links.len() as u16).to_le_bytes());
        let mut remaining = MAX_PROOF_HEADERS;
        for link in &self.links {
            require(link.ancestors.len() <= remaining, "total ancestor limit")?;
            remaining -= link.ancestors.len();
            write_certificate(&mut out, &link.certificate);
            write_transaction(&mut out, &link.mining)?;
            out.extend_from_slice(&(link.ancestors.len() as u16).to_le_bytes());
            link.ancestors.iter().for_each(|h| out.extend_from_slice(&h.0));
            require(out.len() <= MAX_PROOF_BYTES, "proof size limit")?;
        }
        write_certificate(&mut out, &self.target);
        write_transaction(&mut out, &self.coinbase)?;
        require(out.len() <= MAX_PROOF_BYTES, "proof size limit")?;
        Ok(out)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:349-380; src/llmq/quorumproofs.h:20-30
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofError> {
        require(bytes.len() <= MAX_PROOF_BYTES, "proof size limit")?;
        let mut buf = bytes;
        require(read_array::<8>(&mut buf)? == PROOF_MAGIC, "proof version")?;
        let anchor = ProofState {
            network: read_array::<1>(&mut buf)?[0],
            height: u32::from_le_bytes(read_array(&mut buf)?),
            block_hash: read_array(&mut buf)?,
            masternode_root: read_array(&mut buf)?,
            quorum_root: read_array(&mut buf)?,
        };
        let (seed, seed_path) = (read_blob(&mut buf, 1024)?, read_path(&mut buf)?);
        let count = usize::from(u16::from_le_bytes(read_array(&mut buf)?));
        require(count < MAX_PROOF_CERTIFICATES, "certificate limit")?;
        let (mut remaining, mut links) = (MAX_PROOF_HEADERS, Vec::new());
        for _ in 0..count {
            let (certificate, mining) = (read_certificate(&mut buf)?, read_transaction(&mut buf)?);
            let headers = usize::from(u16::from_le_bytes(read_array(&mut buf)?));
            require(headers <= remaining && headers * 80 <= buf.len(), "ancestor length/budget")?;
            remaining -= headers;
            links.push(ProofLink {
                certificate,
                mining,
                ancestors: (0..headers)
                    .map(|_| read_array(&mut buf).map(ProofHeader))
                    .collect::<Result<_, _>>()?,
            });
        }
        let (target, coinbase) = (read_certificate(&mut buf)?, read_transaction(&mut buf)?);
        require(buf.is_empty(), "trailing proof data")?;
        Ok(Self {
            anchor,
            seed,
            seed_path,
            links,
            target,
            coinbase,
        })
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:420-423
    pub fn encode_bootstrap(&self, records: &[ProofProjection]) -> Result<Vec<u8>, ProofError> {
        self.encode_bootstrap_with(&self.verify(&self.anchor)?, records)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:425-447
    pub fn encode_bootstrap_with(
        &self,
        state: &ProofState,
        records: &[ProofProjection],
    ) -> Result<Vec<u8>, ProofError> {
        require(!records.is_empty() && records.len() <= 16, "projection count")?;
        let cb = coinbase(&self.coinbase, &self.target)?;
        require(
            state.network == self.anchor.network
                && state.height == self.target.height
                && state.block_hash == self.target.header.hash()
                && state.masternode_root == cb.merkle_root_mn_list
                && state.quorum_root == cb.merkle_root_quorums,
            "state does not match proof target",
        )?;
        let mut out = Vec::new();
        write_blob(&mut out, &self.encode()?)?;
        out.push(records.len() as u8);
        for record in records {
            let root = if record.kind == 0 {
                state.quorum_root
            } else {
                state.masternode_root
            };
            require(
                record.kind <= 1
                    && !record.leaf.is_empty()
                    && record.leaf.len() != 64
                    && record.leaf.len() <= 4096
                    && record.path.verify(sha256d(&record.leaf), root),
                "projection inclusion",
            )?;
            out.push(record.kind);
            write_blob(&mut out, &record.leaf)?;
            write_path(&mut out, &record.path)?;
        }
        require(out.len() <= MAX_PROOF_BYTES, "bootstrap size limit")?;
        Ok(out)
    }
}
