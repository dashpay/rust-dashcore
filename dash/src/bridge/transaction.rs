//! Transactions and their parts.

use dash_types::Hashable as _;

use super::hash::{txid_from_base, txid_to_base};
use super::script::{
    script_pubkey_from_base, script_pubkey_to_base, script_sig_from_base, script_sig_to_base,
};
use super::{BridgeError, from_base, from_base_error, to_base};
use crate::blockdata::transaction::txin::TxIn;
use crate::blockdata::transaction::txout::TxOut;
use crate::{OutPoint, Transaction, Witness};

/// base-sdk's outpoint.
pub fn out_point_to_base(out_point: &OutPoint) -> dash_primitives::OutPoint {
    dash_primitives::OutPoint::new(txid_to_base(&out_point.txid), out_point.vout)
}

/// This crate's outpoint.
pub fn out_point_from_base(out_point: &dash_primitives::OutPoint) -> OutPoint {
    OutPoint::new(txid_from_base(&out_point.txid()), out_point.index())
}

/// base-sdk's input. The `witness` is left behind.
pub fn tx_in_to_base(input: &TxIn) -> dash_primitives::TxIn {
    dash_primitives::TxIn::new(
        out_point_to_base(&input.previous_output),
        script_sig_to_base(&input.script_sig),
        input.sequence,
    )
}

/// This crate's input, with an empty `witness`.
pub fn tx_in_from_base(input: &dash_primitives::TxIn) -> TxIn {
    TxIn {
        previous_output: out_point_from_base(&input.prevout()),
        script_sig: script_sig_from_base(input.script_sig()),
        sequence: input.sequence(),
        witness: Witness::default(),
    }
}

/// base-sdk's output. A `value` above `i64::MAX` becomes the negative amount with the same 8
/// bytes, which is how Dash Core reads it.
pub fn tx_out_to_base(output: &TxOut) -> dash_primitives::TxOut {
    dash_primitives::TxOut::from_duffs(
        output.value as i64,
        script_pubkey_to_base(&output.script_pubkey),
    )
}

/// This crate's output. A negative amount becomes the `value` with the same 8 bytes.
pub fn tx_out_from_base(output: &dash_primitives::TxOut) -> TxOut {
    TxOut {
        value: output.value() as u64,
        script_pubkey: script_pubkey_from_base(output.script_pubkey()),
    }
}

/// base-sdk's transaction, with the same serialization and txid.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if the transaction can't be serialized, which only a payload built in
/// code can cause (a ProRegTx version 3 without its `net_info`, for one), or if base-sdk refuses
/// the bytes.
pub fn transaction_to_base(tx: &Transaction) -> Result<dash_primitives::Transaction, BridgeError> {
    let base: dash_primitives::Transaction = to_base("transaction", tx)?;
    debug_assert_eq!(base.hash(), txid_to_base(&tx.txid()), "the txid changed on the way");
    Ok(base)
}

/// This crate's transaction, with the same serialization and txid and its payload decoded. A
/// payload this crate can't decode stays raw
/// ([`TransactionPayload::RawPayloadType`](crate::transaction::TransactionPayload::RawPayloadType)).
///
/// # Errors
///
/// [`BridgeError::FromBase`] if this crate refuses the bytes base-sdk wrote, or if the type is a
/// known one spelled `TxType::Unknown`, which only code can build: base-sdk doesn't apply that
/// type's rules to it, so the txid could change.
pub fn transaction_from_base(
    tx: &dash_primitives::Transaction,
) -> Result<Transaction, BridgeError> {
    if !tx.tx_type().is_canonical() {
        return Err(from_base_error("transaction", "a known type spelled as unknown"));
    }
    let core: Transaction = from_base("transaction", tx)?;
    debug_assert_eq!(core.txid(), txid_from_base(&tx.hash()), "the txid changed on the way");
    Ok(core)
}
