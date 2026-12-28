//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS24-509 signatures and their shares.

#[cfg(feature = "bls")]
use core::fmt;

#[cfg(feature = "bls")]
use dash_pkc::bls24::{
    Bls24SigBytes as PkcSigBytes, Bls24SigShare as PkcSigShare, Bls24Signature as PkcSignature,
};
use dash_types::make_bytes;
#[cfg(feature = "bls")]
use delegate::delegate;
#[cfg(feature = "bls")]
use hex_conservative::DisplayHex;

use super::BLS24_SIG_LEN;
#[cfg(feature = "bls")]
use super::{Bls24PublicKey, BlsError, BlsShareId};
use crate::macros::impl_bincode_bytes;

make_bytes! {
    /// BLS24-509 signature bytes (64 bytes, unvalidated).
    Bls24SigBytes, BLS24_SIG_LEN
}

impl_bincode_bytes!(Bls24SigBytes, BLS24_SIG_LEN);

#[cfg(feature = "bls")]
impl Bls24SigBytes {
    /// Reads the bytes as a signature.
    pub fn to(&self) -> Result<Bls24Signature, BlsError> {
        Bls24Signature::from_bytes(self.as_bytes())
    }

    /// Whether the bytes are null or read as a signature that re-encodes to them.
    pub fn is_canonical(&self) -> bool {
        PkcSigBytes::from_bytes(self.to_bytes()).is_canonical()
    }
}

/// A BLS24-509 signature.
#[cfg(feature = "bls")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "Bls24SigBytes", try_from = "Bls24SigBytes"))]
pub struct Bls24Signature(pub(super) PkcSignature);

#[cfg(feature = "bls")]
impl Bls24Signature {
    delegate! {
        to PkcSignature {
            /// Parses a compressed G1 point.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn from_bytes(bytes: &[u8; BLS24_SIG_LEN]) -> Result<Self, BlsError>;
        }
        to self.0 {
            /// The compressed G1 point.
            pub fn to_bytes(&self) -> [u8; BLS24_SIG_LEN];
        }
    }

    /// Sums signatures.
    pub fn aggregate(sigs: &[&Self]) -> Result<Self, BlsError> {
        Ok(Self(PkcSignature::aggregate(&sigs.iter().map(|item| &item.0).collect::<Vec<_>>())?))
    }

    /// Subtracts `other` from this signature.
    pub fn sub_insecure(&self, other: &Self) -> Result<Self, BlsError> {
        Ok(Self(self.0.sub_insecure(&other.0)?))
    }

    /// Checks this aggregate over one digest per key, skipping proofs of possession.
    ///
    /// Run [`Bls24PublicKey::verify_possession`] on each key first, or a rogue key can forge it.
    pub fn verify_aggregates_digests_unchecked(
        &self,
        digests: &[[u8; 32]],
        pks: &[&Bls24PublicKey],
    ) -> Result<(), BlsError> {
        Ok(self.0.verify_aggregates_digests(
            digests,
            &pks.iter().map(|item| &item.0).collect::<Vec<_>>(),
        )?)
    }

    /// Checks this aggregate over one message per key, skipping proofs of possession.
    ///
    /// Run [`Bls24PublicKey::verify_possession`] on each key first, or a rogue key can forge it.
    pub fn verify_aggregates_messages_unchecked(
        &self,
        msgs: &[&[u8]],
        pks: &[&Bls24PublicKey],
    ) -> Result<(), BlsError> {
        Ok(self.0.verify_aggregates_messages(
            msgs,
            &pks.iter().map(|item| &item.0).collect::<Vec<_>>(),
        )?)
    }

    /// Checks this aggregate over one digest every key signed, skipping proofs of possession.
    ///
    /// Run [`Bls24PublicKey::verify_possession`] on each key first, or a rogue key can forge it.
    pub fn fast_verify_aggregates_digest_unchecked(
        &self,
        digest: &[u8; 32],
        pks: &[&Bls24PublicKey],
    ) -> Result<(), BlsError> {
        Ok(self.0.fast_verify_aggregates_digest(
            digest,
            &pks.iter().map(|item| &item.0).collect::<Vec<_>>(),
        )?)
    }

    /// Checks this aggregate over one message every key signed, skipping proofs of possession.
    ///
    /// Run [`Bls24PublicKey::verify_possession`] on each key first, or a rogue key can forge it.
    pub fn fast_verify_aggregates_message_unchecked(
        &self,
        msg: &[u8],
        pks: &[&Bls24PublicKey],
    ) -> Result<(), BlsError> {
        Ok(self.0.fast_verify_aggregates_message(
            msg,
            &pks.iter().map(|item| &item.0).collect::<Vec<_>>(),
        )?)
    }

    /// Evaluates the master signature polynomial at `id`.
    pub fn derive_share(master_sigs: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
        Ok(Self(PkcSignature::derive_share(
            &master_sigs.iter().map(|item| &item.0).collect::<Vec<_>>(),
            id,
        )?))
    }

    /// Recovers the threshold signature from signature shares.
    ///
    /// Shares short of the threshold yield a signature that fails against the master public key.
    pub fn recover_shares(shares: &[&Bls24SigShare]) -> Result<Self, BlsError> {
        let shares: Vec<PkcSigShare> =
            shares.iter().map(|share| PkcSigShare::new(share.id, share.sig.0)).collect();
        let shares: Vec<&PkcSigShare> = shares.iter().collect();
        Ok(Self(PkcSignature::recover_shares(&shares)?))
    }
}

#[cfg(feature = "bls")]
impl fmt::Debug for Bls24Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bls24Signature({})", self.to_bytes().as_hex())
    }
}

#[cfg(feature = "bls")]
impl From<Bls24Signature> for Bls24SigBytes {
    fn from(sig: Bls24Signature) -> Self {
        Self::from_bytes(sig.to_bytes())
    }
}

#[cfg(feature = "bls")]
impl TryFrom<Bls24SigBytes> for Bls24Signature {
    type Error = BlsError;

    fn try_from(bytes: Bls24SigBytes) -> Result<Self, Self::Error> {
        bytes.to()
    }
}

/// A signature share for threshold recovery.
#[cfg(feature = "bls")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Bls24SigShare {
    id: BlsShareId,
    sig: Bls24Signature,
}

#[cfg(feature = "bls")]
impl Bls24SigShare {
    /// Pairs a signature with its participant id.
    pub fn new(id: BlsShareId, sig: Bls24Signature) -> Self {
        Self {
            id,
            sig,
        }
    }

    /// The participant id.
    pub fn id(&self) -> &BlsShareId {
        &self.id
    }

    /// The signature.
    pub fn signature(&self) -> &Bls24Signature {
        &self.sig
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use hex_conservative::hex;

    use super::*;
    use crate::bls::{Bls24SecretKey, Bls24SkBytes};
    use crate::tests::bls24::*;

    #[test_case::test_case(1, DIGEST => Ok(()); "its key and digest")]
    #[test_case::test_case(1, [0; 32] => matches Err(BlsError::VerificationFailed(_)); "another digest")]
    #[test_case::test_case(2, DIGEST => matches Err(BlsError::VerificationFailed(_)); "another key")]
    fn a_signature_verifies_under(seed: u8, digest: [u8; 32]) -> Result<(), BlsError> {
        make_key(seed).public_key().verify_digest(&digest, &make_key(1).sign_digest(&DIGEST))
    }

    /// <https://github.com/dashpay/base-sdk/blob/f905e137/pkgs/pkc/corpus/bls24_aggregate.json5>, `.aggregate[0]`
    #[test]
    fn a_shared_message_aggregate_matches_the_corpus() {
        let sks = [
            hex!("005f163b8fbfec9744cd0a985aed0adecaef642c365795bd298b0047e8c3fc53feb3350a2359b8e4ef1cee7295d0c935ec55a788"),
            hex!("005cd79b07e2dab30c4a48625c986d30abba8093159cd5959e4fdfd1731de094c1f45f27091998339bf80c2e1ebb981138deea8a"),
        ]
        .map(|bytes| Bls24SkBytes::from_bytes(bytes).to().unwrap());
        let pks = sks.each_ref().map(Bls24SecretKey::public_key);
        let sigs = sks.each_ref().map(|sk| sk.sign_message(b"abc"));

        let sig = Bls24Signature::aggregate(&sigs.each_ref()).unwrap();
        assert_eq!(sig.to_bytes(), hex!("a95ecb86597fca5df4fcfae97791aecf7c1292a1ac420560e2e854afb67588be3325e0703e9d65cead8d7340a75dc43550804970a5f9221fed1af49033f3da3b"));
        assert_eq!(sig.fast_verify_aggregates_message_unchecked(b"abc", &pks.each_ref()), Ok(()));
        assert_eq!(
            sig.verify_aggregates_messages_unchecked(&[b"abc", b"abc"], &pks.each_ref()),
            Ok(())
        );
        assert_eq!(sig.sub_insecure(&sigs[1]).unwrap(), sigs[0]);
        assert_eq!(Bls24SecretKey::aggregate(&sks.each_ref()).unwrap().sign_message(b"abc"), sig);
    }

    #[test]
    fn a_message_signature_verifies_under_its_key() {
        let sk = make_key(1);
        assert!(sk.public_key().verify_message(b"msg", &sk.sign_message(b"msg")).is_ok());
    }

    #[test_case::test_case(
        make_key(1).sign_digest(&DIGEST).into() => (true, Ok(make_key(1).sign_digest(&DIGEST)));
        "a signature"
    )]
    #[test_case::test_case(
        [0xff; BLS24_SIG_LEN].into() => matches (false, Err(BlsError::InvalidSignature(_)));
        "bytes that are no signature"
    )]
    fn bytes_read_as_their_signature(
        bytes: Bls24SigBytes,
    ) -> (bool, Result<Bls24Signature, BlsError>) {
        (bytes.is_canonical(), bytes.to())
    }

    #[test]
    fn aggregates_verify_over_their_keys() {
        let [a, b] = [make_key(1), make_key(2)];
        let pks = [&a.public_key(), &b.public_key()];

        let same =
            Bls24Signature::aggregate(&[&a.sign_digest(&DIGEST), &b.sign_digest(&DIGEST)]).unwrap();
        assert!(same.fast_verify_aggregates_digest_unchecked(&DIGEST, &pks).is_ok());

        let distinct =
            Bls24Signature::aggregate(&[&a.sign_digest(&DIGEST), &b.sign_digest(&[8; 32])])
                .unwrap();
        assert!(distinct.verify_aggregates_digests_unchecked(&[DIGEST, [8; 32]], &pks).is_ok());
        assert_eq!(
            distinct.verify_aggregates_digests_unchecked(&[DIGEST], &pks).unwrap_err(),
            BlsError::CountMismatch
        );
        assert_eq!(Bls24Signature::aggregate(&[]).unwrap_err(), BlsError::EmptyAggregation);
    }

    #[cfg(feature = "bincode")]
    #[test]
    fn bytes_encode_as_their_raw_array() {
        let config = bincode::config::standard();
        let sig = Bls24SigBytes::from(make_key(1).sign_digest(&DIGEST));

        let encoded = bincode::encode_to_vec(sig, config).unwrap();
        assert_eq!(encoded, bincode::encode_to_vec(sig.to_bytes(), config).unwrap());
        assert_eq!(bincode::decode_from_slice(&encoded, config).unwrap(), (sig, encoded.len()));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_signature_serializes_as_its_bytes() {
        let sig = make_key(1).sign_digest(&DIGEST);
        let json = serde_json::to_string(&sig).unwrap();

        assert_eq!(json, serde_json::to_string(&Bls24SigBytes::from(sig)).unwrap());
        assert_eq!(serde_json::from_str::<Bls24Signature>(&json).unwrap(), sig);
    }
}
