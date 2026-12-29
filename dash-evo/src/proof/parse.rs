use dash_consensus::hash::sha256d;
use dash_consensus::primitives::{P2pCommitment, Tx, decode_tx, write_commitment};
use dash_params::{LlmqType, available_params};
use dash_primitives::{SpecialPayload, TxType};
use dash_types::Numeric as _;

use crate::cbtx::CBTX_VERSION_CLSIG_AND_BALANCE;

use super::codec::{map_codec_error, map_tx_decode_error};
use super::memo::memoized;
use super::{ProofCertificate, ProofError, ProofMemos, ProofTransaction, require};

// Core: v24.0.7 src/llmq/quorumproofs.cpp:132-137 ConsensusBytes
fn commitment_bytes(qc: &P2pCommitment) -> Vec<u8> {
    let mut out = Vec::new();
    write_commitment(qc, &mut out);
    out
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:139-163
pub fn parse_commitment(bytes: &[u8], expected: LlmqType) -> Result<P2pCommitment, ProofError> {
    parse_commitment_with(bytes, expected, None)
}

/// [`parse_commitment`] with what earlier requests parsed.
pub(super) fn parse_commitment_with(
    bytes: &[u8],
    expected: LlmqType,
    memos: Option<&ProofMemos>,
) -> Result<P2pCommitment, ProofError> {
    let commitment =
        memoized(memos, |m| &m.commitments, || sha256d(bytes), || parse_any_commitment(bytes))?;
    require(commitment.llmq_type() == expected, "unexpected quorum type")?;
    Ok(commitment)
}

fn parse_any_commitment(bytes: &[u8]) -> Result<P2pCommitment, ProofError> {
    require(bytes.len() <= 1024, "commitment size")?;
    let mut cursor = bytes;
    let commitment =
        P2pCommitment::decode(&mut cursor).map_err(|e| map_codec_error(e, Some(bytes)))?;
    require(
        cursor.is_empty()
            && matches!(commitment.version(), 3 | 4)
            && !commitment.is_null()
            && commitment.bls().quorum_public_key.is_valid()
            && !commitment.quorum_hash().is_null(),
        "invalid Basic BLS commitment",
    )?;
    let params =
        available_params(commitment.llmq_type()).ok_or(ProofError("unsupported quorum type"))?;
    let size = u64::from(params.size);
    let threshold = u64::from(params.threshold);
    require(
        (commitment.version() == 4) == (commitment.llmq_type().to_base() == 5)
            && (0..32).contains(&commitment.quorum_index().unwrap_or(0))
            && commitment.signers().num_bits() == size
            && commitment.valid_members().num_bits() == size
            && commitment.signers().count_ones() >= threshold
            && commitment.valid_members().count_ones() >= threshold
            && commitment_bytes(&commitment) == bytes,
        "noncanonical or undersized commitment",
    )?;
    Ok(commitment)
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:165-173
pub fn parse_transaction(bytes: &[u8]) -> Result<Tx, ProofError> {
    require(bytes.len() != 64 && bytes.len() <= 100_000, "transaction size")?;
    let mut cursor = bytes;
    let tx = decode_tx(&mut cursor).map_err(|e| map_tx_decode_error(e, bytes))?.into_value();
    require(cursor.is_empty(), "trailing transaction data")?;
    Ok(tx)
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:178-184
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MiningPayload {
    pub envelope_ok: bool,
    pub payload_ok: bool,
    pub version: u16,
    pub height: u32,
    pub commitment: Vec<u8>,
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:186-209
pub fn parse_mining_payload(bytes: &[u8]) -> Result<MiningPayload, ProofError> {
    let tx = parse_transaction(bytes)?;
    let envelope_ok = tx.is_special_tx_version() && tx.tx_type() == TxType::QuorumCommitment;
    if envelope_ok
        && let Some(Ok(decoded)) = tx.payload()
        && decoded.is_complete()
        && let (SpecialPayload::QuorumCommitment(payload), Some(qc)) =
            (decoded.payload(), decoded.commitment())
    {
        let commitment = commitment_bytes(qc);
        if commitment.len() <= 1024 {
            return Ok(MiningPayload {
                envelope_ok,
                payload_ok: true,
                version: payload.version(),
                height: payload.height().to_u32(),
                commitment,
            });
        }
    }
    Ok(MiningPayload {
        envelope_ok,
        ..MiningPayload::default()
    })
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:211-220
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoinbasePayload {
    pub envelope_ok: bool,
    pub payload_ok: bool,
    pub version: u16,
    pub height: i32,
    pub best_cl_height_diff: u32,
    pub merkle_root_mn_list: [u8; 32],
    pub merkle_root_quorums: [u8; 32],
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:222-243
pub fn parse_coinbase_payload(bytes: &[u8]) -> Result<CoinbasePayload, ProofError> {
    let tx = parse_transaction(bytes)?;
    let envelope_ok = tx.is_coinbase()
        && tx.is_special_tx_version()
        && tx.tx_type() == TxType::CoinbaseCommitment
        && !tx.inputs()[0].script_sig().as_bytes().is_empty()
        && tx.inputs()[0].script_sig().as_bytes().len() <= 100
        && !tx.outputs().is_empty();
    if envelope_ok
        && let Some(Ok(decoded)) = tx.payload()
        && decoded.is_complete()
        && let SpecialPayload::CoinbaseCommitment(cbtx) = decoded.payload()
        && let Ok(diff) = u32::try_from(cbtx.best_cl_height_diff().unwrap_or(0))
    {
        return Ok(CoinbasePayload {
            envelope_ok,
            payload_ok: true,
            version: cbtx.version().to_base(),
            height: cbtx.height().to_u32().cast_signed(),
            best_cl_height_diff: diff,
            merkle_root_mn_list: cbtx.merkle_root_mn_list().to_lendian(),
            merkle_root_quorums: cbtx.merkle_root_quorums().map_or([0; 32], |r| r.to_lendian()),
        });
    }
    Ok(CoinbasePayload {
        envelope_ok,
        ..CoinbasePayload::default()
    })
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:245-255
pub fn coinbase(
    proof: &ProofTransaction,
    cert: &ProofCertificate,
) -> Result<CoinbasePayload, ProofError> {
    coinbase_with(proof, cert, None)
}

/// [`coinbase`] with what earlier requests parsed.
pub(super) fn coinbase_with(
    proof: &ProofTransaction,
    cert: &ProofCertificate,
    memos: Option<&ProofMemos>,
) -> Result<CoinbasePayload, ProofError> {
    require(proof.path.index == 0 && proof.verify(&cert.header), "coinbase inclusion")?;
    let payload = memoized(
        memos,
        |m| &m.coinbase_payloads,
        || sha256d(&proof.transaction),
        || parse_coinbase_payload(&proof.transaction),
    )?;
    require(payload.envelope_ok, "coinbase envelope")?;
    require(
        payload.payload_ok
            && payload.version >= CBTX_VERSION_CLSIG_AND_BALANCE
            && i64::from(payload.height) == i64::from(cert.height)
            && payload.best_cl_height_diff < cert.height
            && payload.merkle_root_quorums != [0; 32],
        "coinbase payload",
    )?;
    Ok(payload)
}
