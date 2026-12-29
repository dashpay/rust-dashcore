//! The payload of a special transaction, decoded on both sides.

use dash_primitives::{SpecialPayload, TxType};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;

use super::{BridgeError, decode_all, from_base_error, to_base_error};
use crate::consensus::{Encodable as _, serialize};
use crate::transaction::{TransactionPayload, TransactionType};

/// base-sdk's payload.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if the payload can't be serialized (see
/// [`transaction_to_base`](super::transaction_to_base)), if base-sdk can't decode the bytes or
/// doesn't read them to their end, and for
/// [`ClassicalWithNonStandardVersionTypeBytesPayloadType`](TransactionPayload::ClassicalWithNonStandardVersionTypeBytesPayloadType),
/// which stands for a transaction without a payload.
pub fn payload_to_base(payload: &TransactionPayload) -> Result<SpecialPayload, BridgeError> {
    let tx_type = match payload {
        TransactionPayload::ClassicalWithNonStandardVersionTypeBytesPayloadType(_) => {
            return Err(to_base_error("payload", "the transaction has none"));
        }
        payload => TxType::from_base(payload.get_type().to_u16()),
    };
    let mut bytes = Vec::new();
    payload.consensus_encode(&mut bytes).map_err(|e| to_base_error("payload", e))?;
    decode_all("payload", &bytes, |cursor| SpecialPayload::decode(tx_type, cursor))
}

/// This crate's payload. One this crate can't decode stays raw
/// ([`RawPayloadType`](TransactionPayload::RawPayloadType)), as it does in a transaction.
///
/// # Errors
///
/// [`BridgeError::FromBase`] for a payload that base-sdk's decoder doesn't give for its type and
/// bytes: one that names the type of a transaction without a payload, or a known type or version
/// spelled as unknown.
pub fn payload_from_base(payload: &SpecialPayload) -> Result<TransactionPayload, BridgeError> {
    use SpecialPayload::*;
    let (tx_type, bytes) = match payload {
        ProviderRegister(p) => (TxType::ProviderRegister, encoded(p)),
        ProviderUpdateService(p) => (TxType::ProviderUpdateService, encoded(p)),
        ProviderUpdateRegistrar(p) => (TxType::ProviderUpdateRegistrar, encoded(p)),
        ProviderUpdateRevoke(p) => (TxType::ProviderUpdateRevoke, encoded(p)),
        UnknownProTxVersion {
            tx_type,
            version,
        } => (*tx_type, encoded(version)),
        CoinbaseCommitment(p) => (TxType::CoinbaseCommitment, encoded(p)),
        QuorumCommitment(p) => (TxType::QuorumCommitment, encoded(p)),
        MnhfSignal(p) => (TxType::MnhfSignal, encoded(p)),
        AssetLock(p) => (TxType::AssetLock, encoded(p)),
        AssetUnlock(p) => (TxType::AssetUnlock, encoded(p)),
        ProviderDissolve(p) => (TxType::ProviderDissolve, encoded(p)),
        ProviderUpdateShare(p) => (TxType::ProviderUpdateShare, encoded(p)),
        ProviderUpdateSharedRegistrar(p) => (TxType::ProviderUpdateSharedRegistrar, encoded(p)),
        Unknown {
            tx_type,
            data,
        } => (*tx_type, data.clone()),
    };
    let raw = tx_type.to_base();
    let decoded = SpecialPayload::decode(TxType::from_base(raw), &mut bytes.as_slice())
        .map_err(|e| from_base_error("payload", e))?;
    if decoded != *payload {
        return Err(from_base_error("payload", "base-sdk reads its bytes as another payload"));
    }
    // The section as a transaction has it: the length, then the payload.
    TransactionType::try_from(raw)
        .unwrap_or(TransactionType::Unknown(raw))
        .consensus_decode(&mut serialize(&bytes).as_slice())
        .map_err(|e| from_base_error("payload", e))?
        .ok_or_else(|| from_base_error("payload", "the transaction type has none"))
}

fn encoded(value: &impl BaseCodec) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.encode(&mut bytes);
    bytes
}
