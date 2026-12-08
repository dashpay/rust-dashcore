use crate::consensus::{Decodable, Encodable};

pub(super) fn decode_with_trailing_bytes<T: Decodable + Encodable>(bytes: &[u8]) -> Option<T> {
    let mut remaining = bytes;
    let payload = T::consensus_decode(&mut remaining).ok()?;
    if remaining.is_empty() {
        return None;
    }

    let prefix = &bytes[..bytes.len() - remaining.len()];
    let mut encoded = Vec::new();
    payload.consensus_encode(&mut encoded).ok()?;
    (encoded == prefix).then_some(payload)
}

#[cfg(test)]
pub(super) mod tests {
    use super::decode_with_trailing_bytes;
    use crate::consensus::{Decodable, Encodable, deserialize, serialize};
    use crate::transaction::{TransactionPayload, TransactionType};
    use crate::{Transaction, Txid};
    use hashes::sha256d;
    use std::fmt::Debug;

    pub(in crate::blockdata::transaction::special_transaction) fn auth_section() -> Vec<u8> {
        [serialize(&vec![0x11u8; 1_952]), serialize(&vec![0x22u8; 3_309])].concat()
    }

    pub(in crate::blockdata::transaction::special_transaction) fn registration_section() -> Vec<u8>
    {
        let mut section = vec![4];
        for (role, key_size, proof_size) in
            [(1, 1_952, 3_309), (2, 1_312, 2_420), (3, 1_952, 3_309), (4, 256, 64)]
        {
            section.push(role);
            section.extend(serialize(&vec![0x33u8; key_size]));
            section.extend(serialize(&vec![0x44u8; proof_size]));
        }
        section.extend(auth_section());
        assert_eq!(section.len(), 19_868);
        section
    }

    pub(in crate::blockdata::transaction::special_transaction) fn assert_prefix_reader<T>(
        tx: &Transaction,
        payload: &T,
        section: &[u8],
        reader: fn(&Transaction) -> Option<T>,
    ) where
        T: Debug + PartialEq + Encodable,
    {
        assert_eq!(reader(tx).as_ref(), Some(payload));

        let tx_type = tx.tx_type();
        let raw_tx = |tx_type: TransactionType, bytes| Transaction {
            special_transaction_payload: Some(TransactionPayload::RawPayloadType(
                tx_type.to_u16(),
                bytes,
            )),
            ..tx.clone()
        };
        let prefix = serialize(payload);
        let extended = [prefix.as_slice(), section].concat();
        let raw = raw_tx(tx_type, extended.clone());
        let wire = serialize(&raw);
        let decoded: Transaction = deserialize(&wire).unwrap();
        assert_eq!(decoded.special_transaction_payload, raw.special_transaction_payload);
        assert_eq!(decoded.tx_type(), tx_type);
        assert_eq!(reader(&decoded).as_ref(), Some(payload));
        assert_eq!(serialize(&decoded), wire);
        assert_eq!(decoded.txid(), Txid::from_raw_hash(sha256d::Hash::hash(&wire)));

        assert_eq!(reader(&raw_tx(TransactionType::Unknown(19), extended.clone())), None);
        assert_eq!(reader(&raw_tx(tx_type, prefix[..prefix.len() - 1].to_vec())), None);
        assert_eq!(reader(&raw_tx(tx_type, prefix)), None);

        let mut future_version = extended;
        future_version[..2].copy_from_slice(&4u16.to_le_bytes());
        let read = reader(&raw_tx(tx_type, future_version));
        if tx_type == TransactionType::ProviderUpdateRevocation {
            assert!(read.is_some());
        } else {
            assert_eq!(read, None);
        }
    }

    #[test]
    fn prefix_must_reencode_to_the_bytes_the_decoder_consumed() {
        let noncanonical = [2, 0];
        let mut bytes = noncanonical.as_slice();
        assert!(bool::consensus_decode(&mut bytes).unwrap());
        assert_eq!(bytes, &[0]);
        assert_eq!(decode_with_trailing_bytes::<bool>(&noncanonical), None);
    }
}
