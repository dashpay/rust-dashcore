//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS24-509 secret keys and their shares.

#[cfg(feature = "bls")]
use core::fmt;

#[cfg(feature = "bls")]
use dash_pkc::__deps::rand_core::TryCryptoRng;
#[cfg(feature = "bls")]
use dash_pkc::bls24::{Bls24SecretKey as PkcSecretKey, Bls24SkShare as PkcSkShare};
use dash_types::make_sbytes;
#[cfg(feature = "bls")]
use delegate::delegate;
#[cfg(feature = "bls")]
use zeroize::Zeroizing;

use super::BLS24_SK_LEN;
#[cfg(feature = "bls")]
use super::{Bls24PublicKey, Bls24SigShare, Bls24Signature, BlsError, BlsShareId};

make_sbytes! {
    /// BLS24-509 secret key bytes (52 bytes, zeroized on drop).
    Bls24SkBytes, BLS24_SK_LEN
}

#[cfg(feature = "bls")]
impl Bls24SkBytes {
    /// Reads the bytes as a secret key.
    pub fn to(&self) -> Result<Bls24SecretKey, BlsError> {
        Bls24SecretKey::from_bytes(self.as_bytes())
    }
}

/// A BLS24-509 secret key.
#[cfg(feature = "bls")]
#[derive(Clone, Eq, PartialEq)]
pub struct Bls24SecretKey(PkcSecretKey);

#[cfg(feature = "bls")]
impl Bls24SecretKey {
    delegate! {
        to PkcSecretKey {
            /// Derives a key from input keying material, as IETF KeyGen does.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn from_ikm(ikm: &[u8]) -> Result<Self, BlsError>;

            /// Parses a 52-byte big-endian scalar.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn from_bytes(bytes: &[u8; BLS24_SK_LEN]) -> Result<Self, BlsError>;
        }
        to self.0 {
            /// The 52-byte big-endian scalar.
            pub fn to_bytes(&self) -> Zeroizing<[u8; BLS24_SK_LEN]>;

            /// Derives the public key.
            #[expr(Bls24PublicKey($))]
            pub fn public_key(&self) -> Bls24PublicKey;

            /// Signs a 32-byte digest.
            #[expr(Bls24Signature($))]
            pub fn sign_digest(&self, digest: &[u8; 32]) -> Bls24Signature;

            /// Signs a message.
            #[expr(Bls24Signature($))]
            pub fn sign_message(&self, msg: &[u8]) -> Bls24Signature;

            /// Proves possession of this key by signing its public key.
            #[expr(Bls24Signature($))]
            pub fn prove_possession(&self) -> Bls24Signature;

            /// Adds `tweak` to the scalar.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, BlsError>;

            /// Multiplies the scalar by `tweak`.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, BlsError>;

            /// Negates the scalar.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn negate(&self) -> Result<Self, BlsError>;
        }
    }

    /// Draws a random key from `rng`.
    pub fn generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, BlsError> {
        PkcSecretKey::generate(rng).map(Self).map_err(|_| BlsError::EntropyUnavailable)
    }

    /// Whether `pubkey` is the public key of this key.
    pub fn verify_pubkey(&self, pubkey: &Bls24PublicKey) -> bool {
        self.0.verify_pubkey(&pubkey.0)
    }

    /// Splits this key into shares for `ids`, any `threshold` of which recover it.
    pub fn split(
        &self,
        threshold: usize,
        ids: &[BlsShareId],
        rng: &mut impl TryCryptoRng,
    ) -> Result<Vec<Bls24SkShare>, BlsError> {
        Ok(self
            .0
            .split(threshold, ids, rng)?
            .iter()
            .map(|share| Bls24SkShare::new(*share.id(), Self(share.secret_key().clone())))
            .collect())
    }

    /// Sums secret keys.
    pub fn aggregate(keys: &[&Self]) -> Result<Self, BlsError> {
        Ok(Self(PkcSecretKey::aggregate(&keys.iter().map(|item| &item.0).collect::<Vec<_>>())?))
    }

    /// Evaluates the master secret key polynomial at `id`.
    pub fn derive_share(master_sks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
        Ok(Self(PkcSecretKey::derive_share(
            &master_sks.iter().map(|item| &item.0).collect::<Vec<_>>(),
            id,
        )?))
    }

    /// Recovers the master secret key from secret key shares.
    ///
    /// Shares short of the threshold yield a key that mismatches with the master keypair.
    pub fn recover_shares(shares: &[&Bls24SkShare]) -> Result<Self, BlsError> {
        let shares: Vec<PkcSkShare> =
            shares.iter().map(|share| PkcSkShare::new(share.id, share.sk.0.clone())).collect();
        let shares: Vec<&PkcSkShare> = shares.iter().collect();
        Ok(Self(PkcSecretKey::recover_shares(&shares)?))
    }
}

#[cfg(feature = "bls")]
impl fmt::Debug for Bls24SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bls24SecretKey(..)")
    }
}

/// A secret key share for threshold signing.
#[cfg(feature = "bls")]
#[derive(Clone)]
pub struct Bls24SkShare {
    id: BlsShareId,
    sk: Bls24SecretKey,
}

#[cfg(feature = "bls")]
impl Bls24SkShare {
    /// Pairs a secret key with its participant id.
    pub fn new(id: BlsShareId, sk: Bls24SecretKey) -> Self {
        Self {
            id,
            sk,
        }
    }

    /// The participant id.
    pub fn id(&self) -> &BlsShareId {
        &self.id
    }

    /// The secret key.
    pub fn secret_key(&self) -> &Bls24SecretKey {
        &self.sk
    }

    /// Signs a 32-byte digest.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Bls24SigShare {
        Bls24SigShare::new(self.id, self.sk.sign_digest(digest))
    }

    /// Signs a message.
    pub fn sign_message(&self, msg: &[u8]) -> Bls24SigShare {
        Bls24SigShare::new(self.id, self.sk.sign_message(msg))
    }
}

#[cfg(feature = "bls")]
impl fmt::Debug for Bls24SkShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bls24SkShare(id={:?})", self.id)
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use hex_conservative::hex;

    use super::*;
    use crate::bls::Bls24PkShare;
    use crate::tests::bls24::*;
    use crate::tests::rng::CounterRng;

    #[test]
    fn a_secret_key_round_trips_through_its_bytes() {
        let sk = make_key(1);

        assert_eq!(Bls24SkBytes::from_bytes(*sk.to_bytes()).to().unwrap(), sk);
        assert!(sk.verify_pubkey(&sk.public_key()));
        assert!(!sk.verify_pubkey(&make_key(2).public_key()));
        assert_eq!(
            Bls24SkBytes::from_bytes([0; BLS24_SK_LEN]).to().unwrap_err(),
            BlsError::InvalidSecretKey
        );
        assert_eq!(Bls24SecretKey::from_ikm(&[1; 31]).unwrap_err(), BlsError::InvalidKeyMaterial);
        assert_ne!(
            Bls24SecretKey::generate(&mut CounterRng(0)).unwrap(),
            Bls24SecretKey::generate(&mut CounterRng(1)).unwrap()
        );
    }

    #[test_case::test_case(|sk, t| sk.add_tweak(t), |pk, t| pk.add_tweak(t); "add_tweak")]
    #[test_case::test_case(|sk, t| sk.mul_tweak(t), |pk, t| pk.mul_tweak(t); "mul_tweak")]
    #[test_case::test_case(|sk, _| sk.negate(), |pk, _| pk.negate(); "negate")]
    fn a_tweaked_secret_key_matches_its_tweaked_public_key(
        sk_op: fn(&Bls24SecretKey, &[u8; BLS24_SK_LEN]) -> Result<Bls24SecretKey, BlsError>,
        pk_op: fn(&Bls24PublicKey, &[u8; BLS24_SK_LEN]) -> Result<Bls24PublicKey, BlsError>,
    ) {
        let (sk, tweak) = (make_key(1), *make_key(2).to_bytes());

        assert_eq!(
            sk_op(&sk, &tweak).unwrap().public_key(),
            pk_op(&sk.public_key(), &tweak).unwrap()
        );
    }

    /// <https://github.com/dashpay/base-sdk/blob/f905e137/pkgs/pkc/corpus/bls24_sign.json5>, `.sign["1"]`
    #[test_case::test_case(
        "",
        "b11bd494f62de56d36db4eb8facbba7a5c7c2b0e3651eb215ae566e1f5295944eb7489c32df7cd1c8b5c02b673603e9fc661a942757884f0fa8803f07bc62071";
        "the empty message"
    )]
    #[test_case::test_case(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "b16f7cfdf84b71a5fe42bb93c69cecf31949ad5b0c835f28cff85999eaef88619d59273666bb89cb1ac36abcd7799ea06e489c9d3bf3c19c5905dc4c67abdcc5";
        "a digest"
    )]
    #[test_case::test_case(
        "616263",
        "b5107ccacf025aeb03c2f029d82b1c5a8a8c95ba5f60f0bf88439def7dcef17ff47eb1e045646e01677af2bbced75471fa6c64f0940bbdb7014a8033c0da2bb4";
        "abc"
    )]
    fn the_secret_key_one_signs_as_the_corpus(msg: &str, sig: &str) {
        let sk = Bls24SkBytes::from_bytes(hex!("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001")).to().unwrap();

        assert_eq!(sk.public_key().to_bytes(), hex!("886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f4138540b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c2a1fc5462c47ae295c72638e85273f8f"));
        assert_eq!(sk.prove_possession().to_bytes(), hex!("aad12f62a98b3c50128aa8ee29f48c0f00f542dc5479d30cd775b49d441ec5026be32f95ba5ee339f39a23d21859b89783ba3aaef36d627eae6750230ce1fe78"));
        assert_eq!(
            sk.sign_message(&hex_conservative::decode_to_vec(msg).unwrap()).to_bytes().to_vec(),
            hex_conservative::decode_to_vec(sig).unwrap()
        );
    }

    #[test]
    fn a_threshold_of_shares_recovers_the_master() {
        let master = make_key(1);
        let ids = [make_id(1), make_id(2), make_id(3)];
        let shares = master.split(2, &ids, &mut CounterRng(0)).unwrap();
        let sig_share = |i: usize| shares[i].sign_digest(&DIGEST);
        let pk_share =
            |i: usize| Bls24PkShare::new(*shares[i].id(), shares[i].secret_key().public_key());

        let recovered = Bls24Signature::recover_shares(&[&sig_share(0), &sig_share(2)]).unwrap();
        assert_eq!(shares[0].sign_message(&DIGEST), sig_share(0));
        assert!(master.public_key().verify_digest(&DIGEST, &recovered).is_ok());
        assert_eq!(Bls24SecretKey::recover_shares(&[&shares[1], &shares[2]]).unwrap(), master);
        assert_eq!(
            Bls24PublicKey::recover_shares(&[&pk_share(0), &pk_share(1)]).unwrap(),
            master.public_key()
        );
        assert_eq!(
            Bls24Signature::recover_shares(&[&sig_share(0)]).unwrap_err(),
            BlsError::InsufficientShares
        );
    }

    #[test]
    fn shares_derive_from_master_polynomials() {
        let (id, sks) = (make_id(1), [&make_key(1), &make_key(2)]);
        let pks = sks.map(Bls24SecretKey::public_key);
        let sigs = sks.map(|sk| sk.sign_digest(&DIGEST));

        let sk = Bls24SecretKey::derive_share(&sks, &id).unwrap();
        assert_eq!(Bls24PublicKey::derive_share(&pks.each_ref(), &id).unwrap(), sk.public_key());
        assert_eq!(
            Bls24Signature::derive_share(&sigs.each_ref(), &id).unwrap(),
            sk.sign_digest(&DIGEST)
        );
        assert_eq!(
            Bls24SecretKey::derive_share(&sks[..1], &id).unwrap_err(),
            BlsError::InsufficientCoefficients
        );
    }
}
