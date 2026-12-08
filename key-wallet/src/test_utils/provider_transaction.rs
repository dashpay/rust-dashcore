use dashcore::consensus::{deserialize, serialize};
use dashcore::transaction::{TransactionPayload, TransactionType};
use dashcore::Transaction;

pub(crate) fn provider_tx_with_optional_section(
    mut tx: Transaction,
    with_section: bool,
) -> Transaction {
    if !with_section {
        return tx;
    }

    let tx_type = tx.tx_type();
    let mut bytes = serialize(tx.special_transaction_payload.as_ref().expect("provider payload"));
    if tx_type == TransactionType::ProviderRegistration {
        bytes.extend([1, 1]); // One owner key entry.
    }
    bytes.extend(serialize(&vec![0x11u8; 1_952]));
    bytes.extend(serialize(&vec![0x22u8; 3_309]));
    if tx_type == TransactionType::ProviderRegistration {
        bytes.extend([0, 0]); // Empty collateral move authorization.
    }
    tx.special_transaction_payload =
        Some(TransactionPayload::RawPayloadType(tx_type.to_u16(), bytes));
    let decoded: Transaction = deserialize(&serialize(&tx)).expect("provider transaction");
    assert_eq!(decoded.special_transaction_payload, tx.special_transaction_payload);
    decoded
}
