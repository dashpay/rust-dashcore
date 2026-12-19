//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-KEM-768 (FIPS 203) key encapsulation.
//!
//! The shared secret is bound to the encapsulation key and to nothing else. A protocol must
//! bind the parties and the purpose itself, for example in the key derivation that follows.

#[cfg(feature = "rand")]
use bitcoin_crypto::key::rand;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed, SharedKey};
use thiserror::Error as ThisError;
use zeroize::{Zeroize, Zeroizing};

/// Encoded ML-KEM-768 encapsulation key length.
pub const MLKEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// ML-KEM-768 ciphertext length.
pub const MLKEM_768_CIPHERTEXT_LEN: usize = 1088;

/// Length of the shared secret.
pub const MLKEM_768_SHARED_SECRET_LEN: usize = 32;

/// Length of the seed `d || z` an ML-KEM-768 key pair is expanded from.
pub const MLKEM_768_SEED_LEN: usize = 64;

/// Length of the randomness one encapsulation consumes.
pub const MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN: usize = 32;

/// Errors produced by ML-KEM-768 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlKem768Error {
    /// The encapsulation key does not have the length of an encoded key.
    #[error("invalid ML-KEM-768 encapsulation key length {0} (expected {MLKEM_768_ENCAPSULATION_KEY_LEN})")]
    InvalidEncapsulationKeyLength(usize),

    /// The encapsulation key holds a coefficient that is not below the modulus.
    #[error("ML-KEM-768 encapsulation key holds a coefficient that is not below the modulus")]
    InvalidEncapsulationKey,

    /// The ciphertext does not have the length of a ciphertext.
    #[error("invalid ML-KEM-768 ciphertext length {0} (expected {MLKEM_768_CIPHERTEXT_LEN})")]
    InvalidCiphertextLength(usize),
}

/// An ML-KEM-768 decapsulation key. Its key material is zeroized when it is dropped.
pub struct MlKem768DecapsulationKey(
    // The box keeps moves from copying the key material.
    Box<DecapsulationKey<MlKem768>>,
);

impl MlKem768DecapsulationKey {
    /// Expands `seed` into its key pair, as `ML-KEM.KeyGen_internal` does.
    pub fn from_seed(seed: &[u8; MLKEM_768_SEED_LEN]) -> Self {
        let mut owned = Seed::from(*seed);
        let key = Box::new(DecapsulationKey::from_seed(owned));
        owned.as_mut_slice().zeroize();
        Self(key)
    }

    /// Returns the encapsulation key of this key pair.
    pub fn encapsulation_key(&self) -> MlKem768EncapsulationKey {
        MlKem768EncapsulationKey(self.0.encapsulation_key().clone())
    }

    /// Returns the shared secret `ciphertext` carries, as `ML-KEM.Decaps` does.
    ///
    /// Only the length is checked. A ciphertext made for another key, or altered, gives a
    /// secret that matches nobody else's (implicit rejection), with no error to tell it apart.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; MLKEM_768_SHARED_SECRET_LEN]>, MlKem768Error> {
        let ciphertext = ciphertext
            .try_into()
            .map_err(|_| MlKem768Error::InvalidCiphertextLength(ciphertext.len()))?;
        Ok(protect(&mut self.0.decapsulate(ciphertext)))
    }
}

/// An ML-KEM-768 encapsulation key that passed the checks of FIPS 203 section 7.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem768EncapsulationKey(EncapsulationKey<MlKem768>);

impl MlKem768EncapsulationKey {
    /// Decodes an encapsulation key. FIPS 203 section 7.2 requires both checks before
    /// encapsulating: the length, and that every coefficient is below the modulus. A key that
    /// passes is not thereby one whose seed anyone holds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlKem768Error> {
        let encoded = bytes
            .try_into()
            .map_err(|_| MlKem768Error::InvalidEncapsulationKeyLength(bytes.len()))?;
        EncapsulationKey::new(encoded).map(Self).map_err(|_| MlKem768Error::InvalidEncapsulationKey)
    }

    /// Returns the encoded key.
    pub fn to_bytes(&self) -> [u8; MLKEM_768_ENCAPSULATION_KEY_LEN] {
        self.0.to_bytes().into()
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, with
    /// randomness drawn from `rng`, as `ML-KEM.Encaps` does.
    #[cfg(feature = "rand")]
    pub fn encapsulate<R: rand::Rng + rand::CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> ([u8; MLKEM_768_CIPHERTEXT_LEN], Zeroizing<[u8; MLKEM_768_SHARED_SECRET_LEN]>) {
        let mut randomness = Zeroizing::new([0; MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN]);
        rng.fill_bytes(randomness.as_mut_slice());
        self.encapsulate_deterministic(&randomness)
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, made
    /// from `randomness`, as `ML-KEM.Encaps_internal` does.
    ///
    /// `randomness` decides the secret, so it must be 32 fresh bytes from a cryptographic
    /// random source, used once and never revealed. This is for callers whose random source is
    /// not a Rust one, and for test vectors.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> ([u8; MLKEM_768_CIPHERTEXT_LEN], Zeroizing<[u8; MLKEM_768_SHARED_SECRET_LEN]>) {
        let (ciphertext, mut shared_secret) = self.0.encapsulate_deterministic(randomness.into());
        (ciphertext.into(), protect(&mut shared_secret))
    }
}

/// Copies `shared_secret` into a buffer that is zeroized on drop, and wipes `shared_secret`.
/// It is borrowed because `SharedKey` is `Copy`: a by-value argument would wipe only a copy.
fn protect(shared_secret: &mut SharedKey) -> Zeroizing<[u8; MLKEM_768_SHARED_SECRET_LEN]> {
    let mut protected = Zeroizing::new([0; MLKEM_768_SHARED_SECRET_LEN]);
    protected.copy_from_slice(shared_secret);
    shared_secret.as_mut_slice().zeroize();
    protected
}

#[cfg(test)]
mod tests {
    use hashes::sha256d;
    use hex_conservative::DisplayHex;

    use super::*;

    const RANDOMNESS: [u8; MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN] =
        [9; MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN];

    /// The modulus `q`. A coefficient is 12 bits and must be below it.
    const MODULUS: u16 = 3329;

    fn key_pair() -> (MlKem768DecapsulationKey, MlKem768EncapsulationKey) {
        let decapsulation_key = MlKem768DecapsulationKey::from_seed(&[7; MLKEM_768_SEED_LEN]);
        let encapsulation_key = decapsulation_key.encapsulation_key();
        (decapsulation_key, encapsulation_key)
    }

    /// Writes `coefficient` as the first 12 bit coefficient of an encoded encapsulation key.
    fn set_first_coefficient(encapsulation_key: &mut [u8], coefficient: u16) {
        encapsulation_key[0] = (coefficient & 0xff) as u8;
        encapsulation_key[1] = (encapsulation_key[1] & 0xf0) | (coefficient >> 8) as u8;
    }

    /// The values are the ones OpenSSL 4.1.0 gives: `openssl genpkey -algorithm ML-KEM-768
    /// -pkeyopt hexseed:0707..07` for the key, and `openssl pkeyutl -decap` with that key for
    /// the secret of the ciphertext.
    #[test]
    fn seed_and_randomness_give_the_pinned_key_ciphertext_and_secret() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) = encapsulation_key.encapsulate_deterministic(&RANDOMNESS);
        let encoded_key = encapsulation_key.to_bytes();

        assert_eq!(
            sha256d::Hash::hash(&encoded_key).as_byte_array().to_lower_hex_string(),
            "5aac0d8129f37f7df44da4c7ac5843c15cc470d42606eb09301efe04f185e014"
        );
        assert_eq!(
            sha256d::Hash::hash(&ciphertext).as_byte_array().to_lower_hex_string(),
            "ede6217f11ddf2e32b190dcdadecfe0d2d7a8be9919ee136451d0b1a044dac0f"
        );
        assert_eq!(
            sent.to_lower_hex_string(),
            "afcf18dfd6b710a09b5cf591d0eb8229d83aa10904934a3ca60a52da5ff36b96"
        );
        assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent));
        assert_eq!(MlKem768EncapsulationKey::from_bytes(&encoded_key), Ok(encapsulation_key));
    }

    #[cfg(feature = "rand")]
    #[test]
    fn encapsulation_draws_new_randomness_that_the_seed_holder_decapsulates() {
        let mut rng = rand::rng();
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) = encapsulation_key.encapsulate(&mut rng);
        let (other_ciphertext, other_sent) = encapsulation_key.encapsulate(&mut rng);

        assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent.clone()));
        assert_ne!(ciphertext, other_ciphertext);
        assert_ne!(sent, other_sent);
    }

    /// A ciphertext for another key, or an altered one, gives a secret that is not the
    /// sender's, and no error to tell the two cases apart by.
    #[test]
    fn ciphertext_not_made_for_the_key_gives_another_secret() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) = encapsulation_key.encapsulate_deterministic(&RANDOMNESS);

        let other_key = MlKem768DecapsulationKey::from_seed(&[8; MLKEM_768_SEED_LEN]);
        assert_ne!(other_key.decapsulate(&ciphertext).expect("decapsulate"), sent);

        let mut altered = ciphertext;
        altered[100] ^= 1;
        assert_ne!(decapsulation_key.decapsulate(&altered).expect("decapsulate"), sent);
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let (decapsulation_key, _) = key_pair();
        let expected = MLKEM_768_ENCAPSULATION_KEY_LEN;
        for len in [0, 20, 33, 1568, expected - 1, expected + 1] {
            assert_eq!(
                MlKem768EncapsulationKey::from_bytes(&vec![0; len]),
                Err(MlKem768Error::InvalidEncapsulationKeyLength(len))
            );
        }
        let expected = MLKEM_768_CIPHERTEXT_LEN;
        for len in [0, expected - 1, expected + 1] {
            assert_eq!(
                decapsulation_key.decapsulate(&vec![0; len]),
                Err(MlKem768Error::InvalidCiphertextLength(len))
            );
        }
    }

    /// Each coefficient of a key must be below `q` = 3329, so 3328 is the largest a key may
    /// hold and 3329 the smallest it may not. A larger one would decode to the same polynomial
    /// as a valid key, so the same key would have a second encoding.
    #[test]
    fn key_with_a_coefficient_not_below_the_modulus_is_refused() {
        let encoded_key = key_pair().1.to_bytes();
        let check = |bytes: &[u8]| MlKem768EncapsulationKey::from_bytes(bytes).map(|_| ());

        let mut altered = encoded_key;
        set_first_coefficient(&mut altered, MODULUS - 1);
        assert_eq!(check(&altered), Ok(()), "the largest coefficient");
        for coefficient in [MODULUS, MODULUS + 1, 0xfff] {
            set_first_coefficient(&mut altered, coefficient);
            assert_eq!(
                check(&altered),
                Err(MlKem768Error::InvalidEncapsulationKey),
                "coefficient {coefficient}"
            );
        }

        // The coefficients end 32 bytes before the end of the key. The 32 bytes after them
        // are the seed of the matrix, which may be any bytes.
        let end_of_coefficients = encoded_key.len() - 32;
        let mut altered = encoded_key;
        altered[end_of_coefficients - 1] = 0xff;
        assert_eq!(
            check(&altered),
            Err(MlKem768Error::InvalidEncapsulationKey),
            "the last coefficient"
        );
        let mut altered = encoded_key;
        altered[end_of_coefficients..].fill(0xff);
        assert_eq!(check(&altered), Ok(()), "the seed of the matrix");
    }
}
