//! Where the node's read stops on a BLS field: a replay of base-sdk's decoders that checks each
//! BLS field as it is read.
//!
//! base-sdk reads BLS fields as bytes and refuses none. The side-cars check them after a whole
//! decode, which gives the node's error whenever base-sdk's decode succeeds. When it fails, the
//! replay says whether a BLS field refused first.

use dash_p2p_core::{
    DeletedQuorum, MnListFormat, PartialMerkleTree, QuorumClSig, QuorumSnapshot,
    SimplifiedMnListEntry,
};
use dash_pkc::bls::{
    BlsEagerPk, BlsEagerSig, BlsGlobalSig, BlsPkBytes, BlsSchemeSource, BlsSigBytes,
};
use dash_primitives::{
    BlockHash, CbCommitmentVersion, DynBitset, MerkleRoot, QuorumHash, QuorumVvecHash, Transaction,
    TxHash, TxType,
};
use dash_types::codec::{BaseCodec, DecodeError as CodecError, EncodeBuf};
use dash_types::{CompactSize, Numeric};

use super::core_payload::{commitment_bls_scheme, eager};

type Replay = Result<(), CodecError>;

/// The error a replay gives when a BLS field refuses.
pub(crate) fn refusal(replay: Replay) -> Option<CodecError> {
    matches!(replay, Err(CodecError::MalleableBls)).then_some(CodecError::MalleableBls)
}

/// Replays `Commitment::decode`.
pub(crate) fn commitment(data: &mut &[u8]) -> Replay {
    let version = u16::decode(data)?;
    u8::decode(data)?;
    QuorumHash::decode(data)?;
    if version == 2 || version == 4 {
        i16::decode(data)?;
    }
    DynBitset::decode(data)?;
    DynBitset::decode(data)?;
    let source = BlsSchemeSource::Version(commitment_bls_scheme(version));
    let _: BlsEagerPk = eager(BlsPkBytes::decode(data)?.as_bytes(), source)?;
    QuorumVvecHash::decode(data)?;
    let _: BlsEagerSig = eager(BlsSigBytes::decode(data)?.as_bytes(), source)?;
    let _: BlsEagerSig = eager(BlsSigBytes::decode(data)?.as_bytes(), source)?;
    Ok(())
}

/// A commitment in a list, read by [`commitment`] through base-sdk's list decoder. It is never
/// encoded.
struct ReplayQc;

impl BaseCodec for ReplayQc {
    fn decode(data: &mut &[u8]) -> Result<Self, CodecError> {
        commitment(data).map(|()| ReplayQc)
    }

    fn encode(&self, _: &mut impl EncodeBuf) {}
}

/// Replays `MnListDiff::decode_as`.
pub(crate) fn diff(data: &mut &[u8], format: MnListFormat) -> Replay {
    if format.has_version_first() {
        u16::decode(data)?;
    }
    BlockHash::decode(data)?;
    BlockHash::decode(data)?;
    PartialMerkleTree::decode(data)?;
    Transaction::decode(data)?;
    if format.has_version_after_cb_tx() {
        u16::decode(data)?;
    }
    Vec::<TxHash>::decode(data)?;
    let count = CompactSize::decode(data)?.into_len(data.len())?;
    for _ in 0..count {
        SimplifiedMnListEntry::decode_as(data, format.has_entry_version())?;
    }
    Vec::<DeletedQuorum>::decode(data)?;
    Vec::<ReplayQc>::decode(data)?;
    if format.has_cl_sigs() {
        Vec::<QuorumClSig>::decode(data)?;
    }
    Ok(())
}

/// Replays `QrInfo::decode_as`.
pub(crate) fn qrinfo(data: &mut &[u8], format: MnListFormat) -> Replay {
    for _ in 0..3 {
        QuorumSnapshot::decode(data)?;
    }
    for _ in 0..5 {
        diff(data, format)?;
    }
    match u8::decode(data)? {
        0 => {}
        1 => {
            QuorumSnapshot::decode(data)?;
            diff(data, format)?;
        }
        value => {
            return Err(CodecError::NonCanonicalBool {
                value,
            });
        }
    }
    Vec::<ReplayQc>::decode(data)?;
    Vec::<QuorumSnapshot>::decode(data)?;
    let count = CompactSize::decode(data)?.into_len(data.len())?;
    for _ in 0..count {
        diff(data, format)?;
    }
    Ok(())
}

/// Whether the node's read of a `tx_type` payload refuses a BLS field before the error
/// base-sdk's decode of `extra` gives: a final commitment's fields, or a CbTx's best ChainLock signature,
/// which fields follow. The other payloads' BLS fields come last.
pub(crate) fn payload_refused(tx_type: TxType, extra: &[u8]) -> bool {
    let data = &mut &extra[..];
    let replay = match tx_type {
        TxType::QuorumCommitment => (|| {
            u16::decode(data)?;
            u32::decode(data)?;
            commitment(data)
        })(),
        TxType::CoinbaseCommitment => (|| {
            let version = CbCommitmentVersion::decode(data)?.to_base();
            u32::decode(data)?;
            MerkleRoot::decode(data)?;
            if version >= 2 {
                MerkleRoot::decode(data)?;
            }
            if version >= 3 {
                CompactSize::decode(data)?;
                let sig = BlsSigBytes::decode(data)?;
                BlsGlobalSig::decode(sig.as_bytes()).map_err(|_| CodecError::MalleableBls)?;
            }
            Ok(())
        })(),
        _ => Ok(()),
    };
    refusal(replay).is_some()
}

#[cfg(test)]
mod tests {
    use dash_pkc::bls::{BlsEagerPk, BlsEagerSig, BlsSchemeSource};
    use dash_primitives::TxType;
    use dash_types::codec::{BaseCodec, DecodeError as CodecError};

    use super::super::core_payload::{CorePayload, commitment_bls_scheme};
    use super::{ReplayQc, commitment, payload_refused};

    const NEITHER_PK: [u8; 48] = [0xff; 48];
    const NEITHER_SIG: [u8; 96] = [0xff; 96];
    const PK_END: usize = 85;
    const VVEC_END: usize = 117;
    const QUORUM_SIG_END: usize = 213;

    /// A version 3 commitment with no signers.
    fn qc(pk: [u8; 48], quorum_sig: [u8; 96], members_sig: [u8; 96]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(3u16.to_le_bytes());
        out.push(1);
        out.extend([0; 32]);
        out.extend([0, 0]);
        out.extend(pk);
        out.extend([0; 32]);
        out.extend(quorum_sig);
        out.extend(members_sig);
        out
    }

    fn replay(bytes: &[u8]) -> Result<(), CodecError> {
        commitment(&mut &bytes[..])
    }

    fn refuses(result: Result<(), CodecError>) -> bool {
        matches!(result, Err(CodecError::MalleableBls))
    }

    #[test]
    fn the_test_fields_are_canonical_in_neither_scheme() {
        for version in [1, 3] {
            let source = BlsSchemeSource::Version(commitment_bls_scheme(version));
            assert!(BlsEagerPk::decode(&NEITHER_PK, source).is_err(), "{version}");
            assert!(BlsEagerSig::decode(&NEITHER_SIG, source).is_err(), "{version}");
        }
    }

    #[test]
    fn a_commitment_replay_refuses_once_a_field_canonical_in_neither_scheme_is_read() {
        let zero = qc([0; 48], [0; 96], [0; 96]);
        assert_eq!(zero.len(), 309);
        assert!(replay(&zero).is_ok());
        assert!(!refuses(replay(&zero[..PK_END])));

        let key = qc(NEITHER_PK, [0; 96], [0; 96]);
        assert!(refuses(replay(&key)));
        assert!(refuses(replay(&key[..PK_END])));
        assert!(!refuses(replay(&key[..PK_END - 1])));

        let sig = qc([0; 48], NEITHER_SIG, [0; 96]);
        assert!(refuses(replay(&sig[..QUORUM_SIG_END])));
        assert!(!refuses(replay(&sig[..QUORUM_SIG_END - 1])));
        assert!(!refuses(replay(&sig[..VVEC_END])));

        let members = qc([0; 48], [0; 96], NEITHER_SIG);
        assert!(refuses(replay(&members)));
        assert!(!refuses(replay(&members[..members.len() - 1])));
    }

    #[test]
    fn a_commitment_list_replay_refuses_inside_its_commitment() {
        let key = qc(NEITHER_PK, [0; 96], [0; 96]);
        let list = [&[1][..], &key[..PK_END]].concat();
        assert!(matches!(Vec::<ReplayQc>::decode(&mut &list[..]), Err(CodecError::MalleableBls)));
        let list = [&[1][..], &key[..PK_END - 1]].concat();
        assert!(!matches!(Vec::<ReplayQc>::decode(&mut &list[..]), Err(CodecError::MalleableBls)));

        let zero = qc([0; 48], [0; 96], [0; 96]);
        let members = qc([0; 48], [0; 96], NEITHER_SIG);
        let list = [&[2][..], &members, &zero[..PK_END - 1]].concat();
        assert!(matches!(Vec::<ReplayQc>::decode(&mut &list[..]), Err(CodecError::MalleableBls)));
        let list = [&[2][..], &zero, &zero[..PK_END - 1]].concat();
        assert!(!matches!(Vec::<ReplayQc>::decode(&mut &list[..]), Err(CodecError::MalleableBls)));
    }

    fn qc_payload(qc: &[u8]) -> Vec<u8> {
        [&1u16.to_le_bytes()[..], &100u32.to_le_bytes(), qc].concat()
    }

    fn cbtx_payload(sig: [u8; 96]) -> Vec<u8> {
        [&3u16.to_le_bytes()[..], &100u32.to_le_bytes(), &[0; 64], &[0], &sig].concat()
    }

    fn is_malleable(tx_type: TxType, extra: &[u8]) -> bool {
        let error = CorePayload::decode(tx_type, extra).expect_err("a cut payload fails");
        assert_eq!(error.tx_type(), tx_type);
        *error.message() == <CodecError>::MalleableBls.to_string()
    }

    #[test]
    fn a_cut_payload_is_refused_as_malleable_only_after_a_refused_field() {
        let key = qc(NEITHER_PK, [0; 96], [0; 96]);
        let refused = qc_payload(&key[..PK_END]);
        assert!(payload_refused(TxType::QuorumCommitment, &refused));
        assert!(is_malleable(TxType::QuorumCommitment, &refused));
        let before = qc_payload(&key[..PK_END - 1]);
        assert!(!payload_refused(TxType::QuorumCommitment, &before));
        assert!(!is_malleable(TxType::QuorumCommitment, &before));
        let zero = qc_payload(&qc([0; 48], [0; 96], [0; 96])[..PK_END]);
        assert!(!payload_refused(TxType::QuorumCommitment, &zero));
        assert!(!is_malleable(TxType::QuorumCommitment, &zero));

        let cbtx = cbtx_payload(NEITHER_SIG);
        assert!(payload_refused(TxType::CoinbaseCommitment, &cbtx));
        assert!(is_malleable(TxType::CoinbaseCommitment, &cbtx));
        let before = &cbtx[..cbtx.len() - 1];
        assert!(!payload_refused(TxType::CoinbaseCommitment, before));
        assert!(!is_malleable(TxType::CoinbaseCommitment, before));
        let zero = cbtx_payload([0; 96]);
        assert!(!payload_refused(TxType::CoinbaseCommitment, &zero));
        assert!(!is_malleable(TxType::CoinbaseCommitment, &zero));
    }
}
