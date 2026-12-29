//! The node-side payload side-car: a decoded special payload together with the BLS objects the
//! node reads from it (T6 §3).
//!
//! Every node site reads a provider payload's operator key and operator signature through
//! [`CorePayload::operator_key`] and [`CorePayload::operator_sig`], from the one object cached
//! with the decode ([`Tx::payload`](super::Tx::payload)), so a key resolved by an earlier check is
//! the key later checks, comparisons and clones see. base-sdk holds both fields as bytes; the
//! side-car builds each object once, at decode, and refuses the payloads Core's payload read
//! refuses.

use core::ops::Deref;

use dash_p2p_core::{MnListDiff, MnListFormat, QrInfo};
use dash_params::LlmqType;
use dash_pkc::bls::core::{BlsPkValue, BlsSigValue};
use dash_pkc::bls::{
    BlsEager, BlsEagerPk, BlsEagerSig, BlsGlobalSig, BlsLazyPk, BlsPkBytes, BlsSchemeKind,
    BlsSchemeSource, BlsSigBytes, BlsWire,
};
use dash_primitives::{
    Commitment, DynBitset, OperatorKey, OperatorSig, PayloadDecode, PayloadError, ProTxVersion,
    QuorumHash, QuorumVvecHash, SpecialPayload, TxType,
};
use dash_types::codec::{BaseCodec, DecodeError as CodecError};

use super::bls_read;
use super::commitment::write_commitment_with;
use super::serialize::{CoreWrite, HashWriter};

/// A decoded special payload and its BLS side-car.
#[derive(Clone, Debug)]
pub struct CorePayload {
    decode: PayloadDecode,
    bls: PayloadBls,
}

/// The BLS objects of one decoded payload.
#[derive(Clone, Debug)]
struct PayloadBls {
    operator_key: Option<BlsLazyPk>,
    operator_sig: Option<BlsEagerSig>,
    commitment: Option<P2pCommitment>,
    global_sig: Option<BlsGlobalSig>,
    mnhf_sig: Option<BlsEagerSig>,
}

impl CorePayload {
    /// Decodes the extra payload of a `tx_type` transaction from the front of `extra`, as
    /// base-sdk's `Transaction::decode_payload` does, and builds its side-car; unread bytes are
    /// not an error here (see [`Self::is_complete`]).
    ///
    /// # Errors
    ///
    /// The `PayloadError` of a recognised type that fails to decode, and the malleable-object
    /// error for a payload whose BLS field the side-car refuses, at the first such field.
    pub fn decode(tx_type: TxType, extra: &[u8]) -> Result<CorePayload, PayloadError> {
        let mut cursor = extra;
        let payload = SpecialPayload::decode(tx_type, &mut cursor).map_err(|error| {
            if bls_read::payload_refused(tx_type, extra) {
                malleable(tx_type)
            } else {
                error
            }
        })?;
        let consumed = extra.len() - cursor.len();
        let bls = PayloadBls {
            operator_key: provider_operator_key(&payload),
            operator_sig: provider_operator_sig(tx_type, &payload)?,
            commitment: match &payload {
                SpecialPayload::QuorumCommitment(qc) => Some(
                    P2pCommitment::new(qc.commitment().clone()).map_err(|_| malleable(tx_type))?,
                ),
                _ => None,
            },
            global_sig: match &payload {
                SpecialPayload::CoinbaseCommitment(cbtx) => cbtx
                    .best_cl_signature()
                    .map(|sig| global_sig(sig).ok_or_else(|| malleable(tx_type)))
                    .transpose()?,
                SpecialPayload::AssetUnlock(unlock) => {
                    Some(global_sig(unlock.quorum_sig()).ok_or_else(|| malleable(tx_type))?)
                }
                _ => None,
            },
            mnhf_sig: match &payload {
                SpecialPayload::MnhfSignal(mnhf) => Some(
                    BlsEager::decode(mnhf.sig().as_bytes(), BlsSchemeSource::AlwaysBasic)
                        .map_err(|_| malleable(tx_type))?,
                ),
                _ => None,
            },
        };
        Ok(Self {
            decode: PayloadDecode::new(payload, consumed, extra.len()),
            bls,
        })
    }

    /// `GetTxPayload`'s "stream empty" condition: the decoder read every byte.
    pub fn is_complete(&self) -> bool {
        self.decode.is_complete()
    }

    /// The decoded special payload.
    pub fn payload(&self) -> &SpecialPayload {
        self.decode.payload()
    }

    /// The operator key of a ProRegTx, ProUpRegTx or ProUpSharedRegTx.
    pub fn operator_key(&self) -> Option<&BlsLazyPk> {
        self.bls.operator_key.as_ref()
    }

    /// The operator signature of a ProUpServTx or ProUpRevTx.
    pub fn operator_sig(&self) -> Option<&BlsEagerSig> {
        self.bls.operator_sig.as_ref()
    }

    /// The best ChainLock signature of a CbTx, as its wire bytes: the caller resolves it under
    /// its `BlsCtx` at the point of use (T6 §11.1).
    pub fn best_cl_signature(&self) -> Option<&BlsGlobalSig> {
        match self.payload() {
            SpecialPayload::CoinbaseCommitment(_) => self.bls.global_sig.as_ref(),
            _ => None,
        }
    }

    /// The quorum signature of an asset unlock, as its wire bytes: the caller resolves it under
    /// its `BlsCtx` at the point of use (T6 §11.1).
    pub fn asset_unlock_quorum_sig(&self) -> Option<&BlsGlobalSig> {
        match self.payload() {
            SpecialPayload::AssetUnlock(_) => self.bls.global_sig.as_ref(),
            _ => None,
        }
    }

    /// The signature of an MnHF signal, under the basic scheme.
    pub fn mnhf_sig(&self) -> Option<&BlsEagerSig> {
        self.bls.mnhf_sig.as_ref()
    }

    /// The BLS objects of a final commitment transaction's commitment.
    pub fn commitment_bls(&self) -> Option<CommitmentBls<'_>> {
        self.bls.commitment.as_ref().map(P2pCommitment::bls)
    }

    /// A final commitment transaction's commitment with its side-car.
    pub fn commitment(&self) -> Option<&P2pCommitment> {
        self.bls.commitment.as_ref()
    }
}

/// The `PayloadError` for a BLS field the side-car refuses.
fn malleable(tx_type: TxType) -> PayloadError {
    PayloadError::new(tx_type, <CodecError>::MalleableBls.to_string())
}

/// A field read under the caller's `BlsCtx`: its wire bytes, when they decode under either
/// flag.
fn global_sig(sig: BlsSigBytes) -> Option<BlsGlobalSig> {
    BlsGlobalSig::decode(sig.as_bytes()).ok()
}

/// The scheme of a final commitment's BLS fields: legacy for versions 1 and 2, basic for any
/// other version, unknown versions included.
#[must_use]
pub const fn commitment_bls_scheme(version: u16) -> BlsSchemeKind {
    BlsSchemeKind::from_legacy(version == 1 || version == 2)
}

/// The BLS objects of an LLMQ final commitment, as commitment verification reads them.
#[derive(Clone, Copy, Debug)]
pub struct CommitmentBls<'a> {
    /// `quorumPublicKey`.
    pub quorum_public_key: &'a BlsEagerPk,
    /// `quorumSig`.
    pub quorum_sig: &'a BlsEagerSig,
    /// `membersSig`.
    pub members_sig: &'a BlsEagerSig,
}

/// The owned BLS objects of one commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommitmentObjects {
    quorum_public_key: BlsEagerPk,
    quorum_sig: BlsEagerSig,
    members_sig: BlsEagerSig,
}

impl CommitmentObjects {
    /// Decodes each BLS field of `qc` under the version's scheme, in wire order.
    pub(crate) fn decode(qc: &Commitment) -> Result<Self, CodecError> {
        let source = BlsSchemeSource::Version(commitment_bls_scheme(qc.version()));
        Ok(Self {
            quorum_public_key: eager(qc.quorum_public_key().as_bytes(), source)?,
            quorum_sig: eager(qc.quorum_sig().as_bytes(), source)?,
            members_sig: eager(qc.members_sig().as_bytes(), source)?,
        })
    }

    fn view(&self) -> CommitmentBls<'_> {
        CommitmentBls {
            quorum_public_key: &self.quorum_public_key,
            quorum_sig: &self.quorum_sig,
            members_sig: &self.members_sig,
        }
    }
}

/// One eager field from its bytes under `source`.
pub(crate) fn eager<K: BlsWire<N>, const N: usize>(
    bytes: &[u8; N],
    source: BlsSchemeSource,
) -> Result<BlsEager<K, N>, CodecError> {
    BlsEager::decode(bytes, source).map_err(|_| CodecError::MalleableBls)
}

/// `CFinalCommitment::IsNull()` with the BLS objects taken from `fields`: no signer and no valid
/// member, a null verification vector hash, and no valid object among the public key and the two
/// signatures. A field whose bytes are not a valid object under the commitment version's scheme
/// counts as absent.
// Core: llmq/commitment.h:118 CFinalCommitment::IsNull
pub fn commitment_is_null(qc: &Commitment, fields: CommitmentBls<'_>) -> bool {
    qc.signers().count_ones() == 0
        && qc.valid_members().count_ones() == 0
        && !fields.quorum_public_key.is_valid()
        && qc.quorum_vvec_hash().is_null()
        && !fields.members_sig.is_valid()
        && !fields.quorum_sig.is_valid()
}

impl Deref for CorePayload {
    type Target = PayloadDecode;

    fn deref(&self) -> &Self::Target {
        &self.decode
    }
}

/// A final commitment with its BLS side-car: the read form of a commitment from every origin, a
/// P2P message, a store or the node's own DKG.
///
/// [`P2pCommitment::new`], [`P2pMnListDiff::new`] and [`P2pQrInfo::new`] are the one place the
/// BLS objects of a read commitment are built (T6 Q-3); [`P2pCommitment::build`] builds one from
/// objects the node computed.
///
/// Two are equal when their fields are, each BLS field compared as its object.
#[derive(Clone, Debug)]
pub struct P2pCommitment {
    qc: Commitment,
    bls: CommitmentObjects,
}

impl P2pCommitment {
    /// The side-car of a decoded commitment: each BLS field decoded under the version's scheme.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalleableBls`] for a field canonical in neither scheme.
    pub fn new(qc: Commitment) -> Result<Self, CodecError> {
        let bls = CommitmentObjects::decode(&qc)?;
        Ok(Self {
            qc,
            bls,
        })
    }

    /// Reads a commitment and builds its side-car, refusing a BLS field that does not decode.
    ///
    /// # Errors
    ///
    /// base-sdk's decode error, or [`CodecError::MalleableBls`] where a BLS field that comes
    /// before that error is canonical in neither scheme.
    pub fn decode(data: &mut &[u8]) -> Result<Self, CodecError> {
        let start = *data;
        match Commitment::decode(data) {
            Ok(qc) => Self::new(qc),
            Err(error) => {
                Err(bls_read::refusal(bls_read::commitment(&mut &start[..])).unwrap_or(error))
            }
        }
    }

    /// `qc` with the side-car of `objects`, whatever `qc`'s own BLS bytes. Tests pair them to
    /// show which one a reader takes.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn cross_paired(qc: Commitment, objects: &P2pCommitment) -> Self {
        Self {
            qc,
            bls: objects.bls.clone(),
        }
    }

    /// A commitment holding `quorum_public_key`, `quorum_sig` and `members_sig` as its side-car,
    /// each written into its bytes under the version's scheme. Tests build commitments with it.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_objects(
        version: u16,
        llmq_type: LlmqType,
        quorum_hash: QuorumHash,
        quorum_index: Option<i16>,
        signers: DynBitset,
        valid_members: DynBitset,
        quorum_public_key: BlsEagerPk,
        quorum_vvec_hash: QuorumVvecHash,
        quorum_sig: BlsEagerSig,
        members_sig: BlsEagerSig,
    ) -> Self {
        let scheme = commitment_bls_scheme(version);
        Self {
            qc: Commitment::new(
                version,
                llmq_type,
                quorum_hash,
                quorum_index,
                signers,
                valid_members,
                BlsPkBytes::from_bytes(quorum_public_key.to_bytes(scheme)),
                quorum_vvec_hash,
                BlsSigBytes::from_bytes(quorum_sig.to_bytes(scheme)),
                BlsSigBytes::from_bytes(members_sig.to_bytes(scheme)),
            ),
            bls: CommitmentObjects {
                quorum_public_key,
                quorum_sig,
                members_sig,
            },
        }
    }

    /// Sets the version, writing the side-car's objects into the bytes under its scheme.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn set_version(&mut self, version: u16) {
        let qc = &self.qc;
        *self = Self::with_objects(
            version,
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            self.bls.quorum_public_key.clone(),
            qc.quorum_vvec_hash(),
            self.bls.quorum_sig.clone(),
            self.bls.members_sig.clone(),
        );
    }

    /// The commitment's BLS objects.
    pub fn bls(&self) -> CommitmentBls<'_> {
        self.bls.view()
    }

    /// The decoded commitment.
    pub fn into_commitment(self) -> Commitment {
        self.qc
    }

    /// Core's serialization of the commitment, its BLS fields re-encoded from the side-car's
    /// objects under the commitment version's scheme ([`write_commitment_with`]).
    pub fn write_core(&self, w: &mut impl CoreWrite) {
        write_commitment_with(&self.qc, self.bls(), w);
    }

    /// The commitment with each BLS field's bytes written from the side-car under the version's
    /// scheme, for base-sdk's encoding outside this crate (A1 §1.3).
    pub fn to_commitment(&self) -> Commitment {
        let scheme = commitment_bls_scheme(self.qc.version());
        let qc = &self.qc;
        Commitment::new(
            qc.version(),
            qc.llmq_type(),
            qc.quorum_hash(),
            qc.quorum_index(),
            qc.signers().clone(),
            qc.valid_members().clone(),
            BlsPkBytes::from_bytes(self.bls.quorum_public_key.to_bytes(scheme)),
            qc.quorum_vvec_hash(),
            BlsSigBytes::from_bytes(self.bls.quorum_sig.to_bytes(scheme)),
            BlsSigBytes::from_bytes(self.bls.members_sig.to_bytes(scheme)),
        )
    }

    /// `::SerializeHash(qc)` of [`P2pCommitment::write_core`]'s bytes.
    pub fn serialize_hash(&self) -> [u8; 32] {
        let mut w = HashWriter::new();
        self.write_core(&mut w);
        w.finish()
    }

    /// Whether the commitment is null ([`commitment_is_null`] over the side-car).
    pub fn is_null(&self) -> bool {
        commitment_is_null(&self.qc, self.bls())
    }

    /// A commitment the node computed, holding the computed objects as its side-car. Each object
    /// is written into the commitment's bytes under the commitment version's scheme.
    pub fn build(parts: CommitmentParts) -> Self {
        let scheme = commitment_bls_scheme(parts.version);
        let bls = CommitmentObjects {
            quorum_public_key: BlsEagerPk::new(parts.quorum_public_key, scheme),
            quorum_sig: BlsEagerSig::new(parts.quorum_sig, scheme),
            members_sig: BlsEagerSig::new(parts.members_sig, scheme),
        };
        Self {
            qc: Commitment::new(
                parts.version,
                parts.llmq_type,
                parts.quorum_hash,
                parts.quorum_index,
                parts.signers,
                parts.valid_members,
                BlsPkBytes::from_bytes(bls.quorum_public_key.to_bytes(scheme)),
                parts.quorum_vvec_hash,
                BlsSigBytes::from_bytes(bls.quorum_sig.to_bytes(scheme)),
                BlsSigBytes::from_bytes(bls.members_sig.to_bytes(scheme)),
            ),
            bls,
        }
    }
}

impl PartialEq for P2pCommitment {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (&self.qc, &other.qc);
        a.version() == b.version()
            && a.llmq_type() == b.llmq_type()
            && a.quorum_hash() == b.quorum_hash()
            && a.quorum_index() == b.quorum_index()
            && a.signers() == b.signers()
            && a.valid_members() == b.valid_members()
            && a.quorum_vvec_hash() == b.quorum_vvec_hash()
            && self.bls == other.bls
    }
}

impl Eq for P2pCommitment {}

/// The fields of a commitment the node computed, for [`P2pCommitment::build`].
#[derive(Clone, Debug)]
pub struct CommitmentParts {
    /// `nVersion`.
    pub version: u16,
    /// `llmqType`.
    pub llmq_type: LlmqType,
    /// `quorumHash`.
    pub quorum_hash: QuorumHash,
    /// `quorumIndex`, serialized by the indexed versions only.
    pub quorum_index: Option<i16>,
    /// `signers`.
    pub signers: DynBitset,
    /// `validMembers`.
    pub valid_members: DynBitset,
    /// `quorumPublicKey`.
    pub quorum_public_key: BlsPkValue,
    /// `quorumVvecHash`.
    pub quorum_vvec_hash: QuorumVvecHash,
    /// `quorumSig`.
    pub quorum_sig: BlsSigValue,
    /// `membersSig`.
    pub members_sig: BlsSigValue,
}

impl Deref for P2pCommitment {
    type Target = Commitment;

    fn deref(&self) -> &Self::Target {
        &self.qc
    }
}

/// The side-cars of a list of commitments, in order.
fn objects_of(qcs: &[Commitment]) -> Result<Vec<CommitmentObjects>, CodecError> {
    qcs.iter().map(CommitmentObjects::decode).collect()
}

/// A decoded `mnlistdiff` with the side-car of its new quorums.
#[derive(Clone, Debug)]
pub struct P2pMnListDiff {
    diff: MnListDiff,
    new_quorums: Vec<CommitmentObjects>,
}

impl P2pMnListDiff {
    /// The side-car of a decoded diff, as [`P2pCommitment::new`] builds each.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalleableBls`] for a field canonical in neither scheme.
    pub fn new(diff: MnListDiff) -> Result<Self, CodecError> {
        let new_quorums = objects_of(diff.new_quorums())?;
        Ok(Self {
            diff,
            new_quorums,
        })
    }

    /// Reads a diff in `format` and builds its side-car, refusing a BLS field that does not
    /// decode.
    ///
    /// # Errors
    ///
    /// As [`P2pCommitment::decode`].
    pub fn decode_as(data: &mut &[u8], format: MnListFormat) -> Result<Self, CodecError> {
        let start = *data;
        match MnListDiff::decode_as(data, format) {
            Ok(diff) => Self::new(diff),
            Err(error) => {
                Err(bls_read::refusal(bls_read::diff(&mut &start[..], format)).unwrap_or(error))
            }
        }
    }

    /// The diff with its side-car.
    pub fn bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(&self.diff, &self.new_quorums)
    }

    /// The decoded diff.
    pub fn into_diff(self) -> MnListDiff {
        self.diff
    }
}

impl Deref for P2pMnListDiff {
    type Target = MnListDiff;

    fn deref(&self) -> &Self::Target {
        &self.diff
    }
}

/// The side-cars of a `qrinfo`'s diffs and commitments.
#[derive(Clone, Debug)]
struct QrInfoBls {
    diff_tip: Vec<CommitmentObjects>,
    diff_h: Vec<CommitmentObjects>,
    diff_h_c: Vec<CommitmentObjects>,
    diff_h_2c: Vec<CommitmentObjects>,
    diff_h_3c: Vec<CommitmentObjects>,
    diff_h_4c: Option<Vec<CommitmentObjects>>,
    last_commitment_per_index: Vec<CommitmentObjects>,
    mn_list_diff_list: Vec<Vec<CommitmentObjects>>,
}

/// A decoded `qrinfo` with the side-car of every commitment it carries.
#[derive(Clone, Debug)]
pub struct P2pQrInfo {
    info: QrInfo,
    bls: QrInfoBls,
}

impl P2pQrInfo {
    /// The side-car of a decoded rotation info, as [`P2pCommitment::new`] builds each, in wire
    /// order.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalleableBls`] for a field canonical in neither scheme.
    pub fn new(info: QrInfo) -> Result<Self, CodecError> {
        let of = |diff: &MnListDiff| objects_of(diff.new_quorums());
        let bls = QrInfoBls {
            diff_tip: of(info.diff_tip())?,
            diff_h: of(info.diff_h())?,
            diff_h_c: of(info.diff_h_c())?,
            diff_h_2c: of(info.diff_h_2c())?,
            diff_h_3c: of(info.diff_h_3c())?,
            diff_h_4c: info.cycle_h_4c().as_ref().map(|cycle| of(cycle.diff())).transpose()?,
            last_commitment_per_index: objects_of(info.last_commitment_per_index())?,
            mn_list_diff_list: info.mn_list_diff_list().iter().map(of).collect::<Result<_, _>>()?,
        };
        Ok(Self {
            info,
            bls,
        })
    }

    /// Reads a rotation info in `format` and builds its side-car, refusing a BLS field that does
    /// not decode.
    ///
    /// # Errors
    ///
    /// As [`P2pCommitment::decode`].
    pub fn decode_as(data: &mut &[u8], format: MnListFormat) -> Result<Self, CodecError> {
        let start = *data;
        match QrInfo::decode_as(data, format) {
            Ok(info) => Self::new(info),
            Err(error) => {
                Err(bls_read::refusal(bls_read::qrinfo(&mut &start[..], format)).unwrap_or(error))
            }
        }
    }

    /// `diff_tip` with its side-car.
    pub fn diff_tip_bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(self.info.diff_tip(), &self.bls.diff_tip)
    }

    /// `diff_h` with its side-car.
    pub fn diff_h_bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(self.info.diff_h(), &self.bls.diff_h)
    }

    /// `diff_h_c` with its side-car.
    pub fn diff_h_c_bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(self.info.diff_h_c(), &self.bls.diff_h_c)
    }

    /// `diff_h_2c` with its side-car.
    pub fn diff_h_2c_bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(self.info.diff_h_2c(), &self.bls.diff_h_2c)
    }

    /// `diff_h_3c` with its side-car.
    pub fn diff_h_3c_bls(&self) -> MnListDiffBls<'_> {
        MnListDiffBls::of(self.info.diff_h_3c(), &self.bls.diff_h_3c)
    }

    /// The H-4C cycle's diff with its side-car, when the extra share is present.
    pub fn diff_h_4c_bls(&self) -> Option<MnListDiffBls<'_>> {
        self.info
            .cycle_h_4c()
            .as_ref()
            .zip(self.bls.diff_h_4c.as_ref())
            .map(|(cycle, objects)| MnListDiffBls::of(cycle.diff(), objects))
    }

    /// `mn_list_diff_list` with the side-car of each diff, in wire order.
    pub fn mn_list_diff_list_bls(&self) -> impl ExactSizeIterator<Item = MnListDiffBls<'_>> {
        self.info
            .mn_list_diff_list()
            .iter()
            .zip(&self.bls.mn_list_diff_list)
            .map(|(diff, objects)| MnListDiffBls::of(diff, objects))
    }

    /// `last_commitment_per_index`, each with its BLS objects, in wire order.
    pub fn last_commitment_bls(
        &self,
    ) -> impl ExactSizeIterator<Item = (&Commitment, CommitmentBls<'_>)> {
        self.info
            .last_commitment_per_index()
            .iter()
            .zip(&self.bls.last_commitment_per_index)
            .map(|(qc, objects)| (qc, objects.view()))
    }

    /// `last_commitment_per_index`, each as an owned [`P2pCommitment`] holding this read's
    /// side-car, in wire order.
    pub fn last_commitment_reads(&self) -> impl ExactSizeIterator<Item = P2pCommitment> + '_ {
        self.info.last_commitment_per_index().iter().zip(&self.bls.last_commitment_per_index).map(
            |(qc, objects)| P2pCommitment {
                qc: qc.clone(),
                bls: objects.clone(),
            },
        )
    }

    /// The decoded rotation info.
    pub fn into_info(self) -> QrInfo {
        self.info
    }
}

impl Deref for P2pQrInfo {
    type Target = QrInfo;

    fn deref(&self) -> &Self::Target {
        &self.info
    }
}

/// One diff of a P2P message, with the side-car of its new quorums.
#[derive(Clone, Copy, Debug)]
pub struct MnListDiffBls<'a> {
    diff: &'a MnListDiff,
    objects: &'a [CommitmentObjects],
}

impl<'a> MnListDiffBls<'a> {
    fn of(diff: &'a MnListDiff, objects: &'a [CommitmentObjects]) -> Self {
        Self {
            diff,
            objects,
        }
    }

    /// `new_quorums`, each with its BLS objects, in wire order.
    pub fn new_quorum_bls(
        &self,
    ) -> impl ExactSizeIterator<Item = (&'a Commitment, CommitmentBls<'a>)> + use<'a> {
        self.diff.new_quorums().iter().zip(self.objects).map(|(qc, objects)| (qc, objects.view()))
    }

    /// `new_quorums`, each as an owned [`P2pCommitment`] holding this read's side-car, in wire
    /// order: a holder keeps the side-car the read built and builds none of its own.
    pub fn new_quorum_reads(&self) -> impl ExactSizeIterator<Item = P2pCommitment> + use<'a> {
        self.diff.new_quorums().iter().zip(self.objects).map(|(qc, objects)| P2pCommitment {
            qc: qc.clone(),
            bls: objects.clone(),
        })
    }
}

impl Deref for MnListDiffBls<'_> {
    type Target = MnListDiff;

    fn deref(&self) -> &Self::Target {
        self.diff
    }
}

/// The scheme a provider payload's BLS fields (types 1 to 4) decode and encode under: legacy for
/// version 1 only (`nVersion == ProTxVersion::LegacyBLS`).
#[must_use]
pub const fn protx_key_scheme(version: ProTxVersion) -> BlsSchemeKind {
    BlsSchemeKind::from_legacy(matches!(version, ProTxVersion::LegacyBls))
}

/// The operator key object of a ProRegTx, ProUpRegTx or ProUpSharedRegTx.
fn provider_operator_key(payload: &SpecialPayload) -> Option<BlsLazyPk> {
    Some(match payload {
        SpecialPayload::ProviderRegister(p) => {
            pro_tx_operator_key(&p.pub_key_operator(), p.version())
        }
        SpecialPayload::ProviderUpdateRegistrar(p) => {
            pro_tx_operator_key(&p.pub_key_operator(), p.version())
        }
        SpecialPayload::ProviderUpdateSharedRegistrar(p) => {
            shared_operator_key(&p.pub_key_operator())
        }
        _ => return None,
    })
}

/// The operator key of a ProRegTx or ProUpRegTx of `version`: its bytes under the version's
/// scheme (Core's `CBLSLazyWrapper::Unserialize`).
#[must_use]
pub fn pro_tx_operator_key(key: &OperatorKey, version: ProTxVersion) -> BlsLazyPk {
    BlsLazyPk::from_bytes(key.as_bytes().as_bytes(), version_source(version))
}

/// The operator key of a ProUpSharedRegTx: its bytes under the basic scheme always.
#[must_use]
pub fn shared_operator_key(key: &OperatorKey) -> BlsLazyPk {
    BlsLazyPk::from_bytes(key.as_bytes().as_bytes(), BlsSchemeSource::AlwaysBasic)
}

/// The operator signature object of a ProUpServTx or ProUpRevTx under the version's scheme (Core's
/// `CBLSWrapper::Unserialize`).
fn provider_operator_sig(
    tx_type: TxType,
    payload: &SpecialPayload,
) -> Result<Option<BlsEagerSig>, PayloadError> {
    let (sig, version) = match payload {
        SpecialPayload::ProviderUpdateService(p) => (p.sig(), p.version()),
        SpecialPayload::ProviderUpdateRevoke(p) => (p.sig(), p.version()),
        _ => return Ok(None),
    };
    pro_tx_operator_sig(&sig, version)
        .map(Some)
        .ok_or_else(|| PayloadError::new(tx_type, "malleable BLS object".into()))
}

/// The operator signature of a ProUpServTx or ProUpRevTx of `version`: its bytes under the
/// version's scheme, or under the other scheme when canonical only there (Core's
/// `CBLSWrapper::Unserialize`); `None` when Core's payload read refuses it.
#[must_use]
pub fn pro_tx_operator_sig(sig: &OperatorSig, version: ProTxVersion) -> Option<BlsEagerSig> {
    BlsEager::decode(sig.as_bytes().as_bytes(), version_source(version)).ok()
}

const fn version_source(version: ProTxVersion) -> BlsSchemeSource {
    BlsSchemeSource::Version(protx_key_scheme(version))
}
